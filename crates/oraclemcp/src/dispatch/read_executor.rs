//! The single served caller-read entry for the current proof pipeline.
//!
//! Admission deliberately calls the existing semantic and catalog proof in
//! its existing order. Later guard work can strengthen that proof here without
//! giving a served tool a raw query capability.

use super::policy_scope::PolicyScope;
use super::*;
use oraclemcp_db::{
    FgaEvidence, FgaEvidencePolicy, PlanStatementId, ReadPlanProofError, ReadQueryProvenance,
    RelationSecurityFeature, RelationSecurityObservation, RelationSecurityProofError,
    RelationSecurityState, VerifiedPlanTable, prove_semantic_read_plan,
    resolve_semantic_read_relations,
};
#[cfg(test)]
use oraclemcp_guard::semantic_read_plan_checked;
use oraclemcp_guard::semantic_read_plan_checked_with_shape;
use oraclemcp_guard::shape_oracle::StatementShapeOracle;

/// Await a connection-acquisition phase only for the remaining request
/// budget. A connector can perform more than one network operation (primary
/// driver, guarded fallback, and optional pool bootstrap), so its awaits need
/// an outer deadline in addition to per-wire timeouts.
pub(super) async fn await_request_bounded<T, F>(
    cx: &Cx,
    request_budget: &RequestBudget,
    future: F,
    phase: &'static str,
) -> Result<T, DbError>
where
    F: Future<Output = Result<T, DbError>>,
{
    request_budget.enforce(cx)?;
    let request_deadline = request_budget.deadline();
    let caller_deadline = cx.budget().deadline;
    let deadline = match (request_deadline, caller_deadline) {
        (Some(request), Some(caller)) => Some(request.min(caller)),
        (Some(deadline), None) | (None, Some(deadline)) => Some(deadline),
        (None, None) => None,
    };
    let now = cx.now();
    let timeout = match deadline {
        Some(deadline) if now >= deadline => {
            return Err(DbError::Cancelled(format!(
                "{phase}: request budget exhausted before acquisition"
            )));
        }
        Some(deadline) => Duration::from_nanos(deadline.as_nanos().saturating_sub(now.as_nanos())),
        None => DEFAULT_REQUEST_TIMEOUT,
    };
    match asupersync::time::timeout(cx.now(), timeout, future).await {
        Ok(result) => result,
        Err(_) => Err(DbError::Cancelled(format!(
            "{phase}: request budget deadline exceeded"
        ))),
    }
}

pub(super) async fn close_query_cost_metadata_session(
    cx: &Cx,
    session: Option<Box<dyn OracleConnection>>,
) -> Result<(), DbError> {
    let Some(session) = session else {
        return Ok(());
    };
    close_query_cost_metadata_session_ref(cx, session.as_ref()).await
}

pub(super) async fn close_query_cost_metadata_session_ref(
    cx: &Cx,
    session: &dyn OracleConnection,
) -> Result<(), DbError> {
    let cleanup_budget = RequestBudget::fresh_cleanup(cx.now());
    run_cleanup_with_budget(cx, &cleanup_budget, session.close(cx)).await
}

/// Observe read failures at the connection-ownership boundary.
///
/// A dispatcher-owned primary connection is retained across calls, so an
/// uncertain read failure must quarantine that physical session. A stateless
/// [`OraclePool`] owns and dirty-discards the failed checkout itself; poisoning
/// the dispatcher's unrelated primary session would be both unnecessary and
/// incorrect. Keeping that distinction in this decorator prevents individual
/// read helpers from silently choosing different reuse semantics.
pub(super) struct ReadUncertaintyConn<'a> {
    pub(super) inner: &'a dyn OracleConnection,
    pub(super) quarantine: Option<&'a SyncMutex<Option<ConnectionQuarantine>>>,
    pub(super) provenance: ReadQueryProvenance,
}

impl ReadUncertaintyConn<'_> {
    fn observe<T>(&self, operation: &str, result: Result<T, DbError>) -> Result<T, DbError> {
        let Err(err) = result else {
            return result;
        };
        if err.is_uncertain_session_state()
            && let Some(quarantine) = self.quarantine
            && let Err(mark_err) = mark_connection_quarantined_recoverable(
                quarantine,
                AuditOutcome::UnknownDiscarded,
                format!("{operation} failed at an uncertain read boundary: {err}"),
            )
        {
            return Err(DbError::Refused(Box::new(mark_err)));
        }
        Err(err)
    }
}

/// Observe one server-owned COUNT cell before the ordinary page serializer.
/// The rows still go through the same serializer and masking audit.
struct ImpactCountConn<'a> {
    inner: &'a ReadUncertaintyConn<'a>,
    count: &'a std::sync::OnceLock<u64>,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for ImpactCountConn<'_> {
    fn backend(&self) -> OracleBackend {
        self.inner.backend()
    }

    async fn close(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.close(cx).await
    }

    async fn ping(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.ping(cx).await
    }

    async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.inner.describe(cx).await
    }

    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.inner.query_rows(cx, sql, binds).await
    }

    async fn query_rows_with_serialize_options(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        options: &SerializeOptions,
    ) -> Result<Vec<OracleRow>, DbError> {
        self.query_rows_with_provenance(cx, sql, binds, self.inner.provenance, Some(options))
            .await
    }

    async fn query_rows_with_provenance(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        provenance: ReadQueryProvenance,
        options: Option<&SerializeOptions>,
    ) -> Result<Vec<OracleRow>, DbError> {
        let rows = self
            .inner
            .query_rows_with_provenance(cx, sql, binds, provenance, options)
            .await?;
        if let [row] = rows.as_slice()
            && let [(name, cell)] = row.columns.as_slice()
            && name == "COUNT(*)"
            && cell.oracle_type == "NUMBER"
            && cell.bytes.is_none()
            && cell.structured.is_none()
            && cell.structured_contract_version.is_none()
            && cell.nested_result.is_none()
            && cell.source_length.is_none()
            && let Some(text) = cell.text()
            && text.bytes().all(|byte| byte.is_ascii_digit())
            && let Ok(value) = text.parse::<u64>()
        {
            self.count.set(value).map_err(|_| {
                DbError::Internal("multiple reads for a single impact count".into())
            })?;
        }
        Ok(rows)
    }

    async fn execute(&self, cx: &Cx, sql: &str, binds: &[OracleBind]) -> Result<u64, DbError> {
        self.inner.execute(cx, sql, binds).await
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Err(DbError::Internal("impact count cannot commit".into()))
    }

    async fn rollback(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.rollback(cx).await
    }

    async fn flashback_disable(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.flashback_disable(cx).await
    }
}

/// Count only the generated statement's rows in a plan table whose identity
/// was verified by `resolve_plan_table`. Object names cannot be bound, so the
/// private `VerifiedPlanTable` fields are rechecked against Oracle identifier
/// grammar before constructing this one server-owned query. Read errors retain
/// the normal server-read provenance boundary.
pub(super) async fn verified_plan_table_row_count(
    cx: &Cx,
    conn: &dyn OracleConnection,
    table: &VerifiedPlanTable,
    statement_id: &PlanStatementId,
) -> Result<Option<i64>, DbError> {
    let owner = table.owner();
    let name = table.name();
    if !verified_plan_identifier(owner) || !verified_plan_identifier(name) {
        return Err(DbError::Internal(
            "verified plan table contained an invalid identifier".to_owned(),
        ));
    }
    let sql =
        format!("SELECT COUNT(*) AS ROW_COUNT FROM \"{owner}\".\"{name}\" WHERE statement_id = :1");
    let observed = ReadUncertaintyConn {
        inner: conn,
        quarantine: None,
        provenance: ReadQueryProvenance::ServerRead,
    };
    let rows = observed
        .query_rows(
            cx,
            &sql,
            &[OracleBind::String(statement_id.as_str().to_owned())],
        )
        .await?;
    Ok(rows.first().and_then(|row| row.parse_i64("ROW_COUNT")))
}

fn verified_plan_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || b"_$#".contains(&byte)
        })
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for ReadUncertaintyConn<'_> {
    fn backend(&self) -> OracleBackend {
        self.inner.backend()
    }

    async fn open_policy_observation_session(
        &self,
        cx: &Cx,
    ) -> Result<Box<dyn OracleConnection>, DbError> {
        // Failures on this owned diagnostic session cannot quarantine the primary.
        self.inner.open_policy_observation_session(cx).await
    }

    async fn close(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.close(cx).await
    }

    async fn ping(&self, cx: &Cx) -> Result<(), DbError> {
        self.observe("database ping", self.inner.ping(cx).await)
    }

    async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.observe("database describe", self.inner.describe(cx).await)
    }

    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.observe(
            "query",
            self.inner
                .query_rows_with_provenance(cx, sql, binds, self.provenance, None)
                .await,
        )
    }

    async fn query_rows_with_provenance(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        provenance: ReadQueryProvenance,
        serialize_opts: Option<&SerializeOptions>,
    ) -> Result<Vec<OracleRow>, DbError> {
        self.observe(
            "query",
            self.inner
                .query_rows_with_provenance(cx, sql, binds, provenance, serialize_opts)
                .await,
        )
    }

    async fn query_rows_with_serialize_options(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        serialize_opts: &SerializeOptions,
    ) -> Result<Vec<OracleRow>, DbError> {
        self.observe(
            "query",
            self.inner
                .query_rows_with_provenance(cx, sql, binds, self.provenance, Some(serialize_opts))
                .await,
        )
    }

    async fn query_row_stream(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        arraysize: usize,
        serialize_opts: &SerializeOptions,
    ) -> Result<QueryRowStreamStart, DbError> {
        self.query_row_stream_with_provenance(
            cx,
            sql,
            binds,
            arraysize,
            serialize_opts,
            self.provenance,
        )
        .await
    }

    async fn query_row_stream_with_provenance(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        arraysize: usize,
        serialize_opts: &SerializeOptions,
        provenance: ReadQueryProvenance,
    ) -> Result<QueryRowStreamStart, DbError> {
        self.observe(
            "row stream startup",
            self.inner
                .query_row_stream_with_provenance(
                    cx,
                    sql,
                    binds,
                    arraysize,
                    serialize_opts,
                    provenance,
                )
                .await,
        )
    }

    async fn query_rows_named(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[(String, OracleBind)],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.observe(
            "named-bind query",
            self.inner.query_rows_named(cx, sql, binds).await,
        )
    }

    async fn query_rows_named_with_serialize_options(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[(String, OracleBind)],
        serialize_opts: &SerializeOptions,
    ) -> Result<Vec<OracleRow>, DbError> {
        self.observe(
            "named-bind query",
            self.inner
                .query_rows_named_with_serialize_options(cx, sql, binds, serialize_opts)
                .await,
        )
    }

    async fn query_optional_row(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Option<OracleRow>, DbError> {
        self.observe(
            "optional-row query",
            self.inner.query_optional_row(cx, sql, binds).await,
        )
    }

    async fn execute(&self, cx: &Cx, sql: &str, binds: &[OracleBind]) -> Result<u64, DbError> {
        self.inner.execute(cx, sql, binds).await
    }

    async fn commit(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.commit(cx).await
    }

    async fn rollback(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.rollback(cx).await
    }

    fn call_timeout(&self) -> Result<Option<Duration>, DbError> {
        self.inner.call_timeout()
    }

    fn set_call_timeout(&self, timeout: Option<Duration>) -> Result<(), DbError> {
        self.inner.set_call_timeout(timeout)
    }

    fn request_deadline(&self, cx: &Cx) -> Result<Option<Time>, DbError> {
        self.inner.request_deadline(cx)
    }

    fn set_request_deadline(&self, cx: &Cx, deadline: Option<Time>) -> Result<(), DbError> {
        self.inner.set_request_deadline(cx, deadline)
    }

    fn request_quota(&self, cx: &Cx) -> Result<Option<DbRequestQuota>, DbError> {
        self.inner.request_quota(cx)
    }

    fn set_request_quota(&self, cx: &Cx, quota: Option<DbRequestQuota>) -> Result<(), DbError> {
        self.inner.set_request_quota(cx, quota)
    }

    async fn flashback_disable(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.flashback_disable(cx).await
    }
}

#[derive(Clone, Copy)]
pub(super) struct GeneratedReadAuditCtx<'a> {
    pub(super) entry: AuditEntryCtx<'a>,
    pub(super) tool: &'a str,
    /// Catalog/audit probes run before the served read and therefore need the
    /// same recoverable-loss quarantine as the read itself.
    pub(super) quarantine: &'a SyncMutex<Option<ConnectionQuarantine>>,
}

pub(super) struct GuardedGeneratedReadConn<'a> {
    pub(super) inner: &'a dyn OracleConnection,
    pub(super) catalog_cache: &'a OracleCatalogResolverCache,
    pub(super) audit: GeneratedReadAuditCtx<'a>,
}

impl GuardedGeneratedReadConn<'_> {
    async fn before_query(
        &self,
        cx: &Cx,
        sql: &str,
        provenance: ReadQueryProvenance,
    ) -> Result<(String, Option<u64>), DbError> {
        let refusal = match provenance {
            ReadQueryProvenance::CallerRead | ReadQueryProvenance::ServerRead => Some(
                ErrorEnvelope::new(
                    ErrorClass::PolicyDenied,
                    "metadata read requires a closed catalog query identity",
                )
                .with_next_step("use a CatalogQueryId for server-owned dictionary reads")
                .with_structured_reason(
                    StructuredReason::new(ReasonCategory::UnprovenSideEffect)
                        .with_offending_construct("application_read_provenance"),
                ),
            ),
            ReadQueryProvenance::Catalog(id) if id.spec().sql != sql => Some(
                ErrorEnvelope::new(
                    ErrorClass::ForbiddenStatement,
                    "catalog query text does not match its closed query identity",
                )
                .with_next_step("use the SQL paired with the selected CatalogQueryId")
                .with_structured_reason(
                    StructuredReason::new(ReasonCategory::UnprovenSideEffect)
                        .with_offending_construct("catalog_query_provenance_mismatch"),
                ),
            ),
            ReadQueryProvenance::Catalog(_) => None,
        };
        if let Some(refusal) = refusal {
            append_audit_with_observed_scn_and_failure(
                self.audit.entry,
                self.audit.tool,
                sql,
                "READ_ONLY",
                None,
                AuditOutcome::Failed,
                None,
                Some(&refusal),
            )
            .map_err(|error| DbError::Refused(Box::new(error)))?;
            return Err(DbError::Refused(Box::new(refusal)));
        }
        // This label is supplied by the closed CatalogQueryId boundary and
        // checked bind schema; caller text never receives the catalog label.
        let danger = audit_danger_string(DangerLevel::Safe);
        let observed_scn = match self.audit.entry.auditor {
            Some(_) => {
                let observed = ReadUncertaintyConn {
                    inner: self.inner,
                    quarantine: Some(self.audit.quarantine),
                    provenance: ReadQueryProvenance::ServerRead,
                };
                observed_scn_for_audit(cx, &observed, self.catalog_cache, self.audit.entry).await?
            }
            None => None,
        };
        append_audit_with_observed_scn(
            self.audit.entry,
            self.audit.tool,
            sql,
            &danger,
            None,
            AuditOutcome::Pending,
            observed_scn,
        )
        .map_err(|error| DbError::Refused(Box::new(error)))?;
        Ok((danger, observed_scn))
    }

    fn after_query(
        &self,
        sql: &str,
        danger: &str,
        outcome: AuditOutcome,
        observed_scn: Option<u64>,
        failure: Option<&ErrorEnvelope>,
    ) -> Result<(), DbError> {
        append_audit_with_observed_scn_and_failure(
            self.audit.entry,
            self.audit.tool,
            sql,
            danger,
            None,
            outcome,
            observed_scn,
            failure,
        )
        .map_err(|error| DbError::Refused(Box::new(error)))
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for GuardedGeneratedReadConn<'_> {
    fn backend(&self) -> OracleBackend {
        self.inner.backend()
    }

    async fn open_policy_observation_session(
        &self,
        cx: &Cx,
    ) -> Result<Box<dyn OracleConnection>, DbError> {
        // Failures on this owned diagnostic session cannot quarantine the primary.
        self.inner.open_policy_observation_session(cx).await
    }

    async fn close(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.close(cx).await
    }

    async fn ping(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.ping(cx).await
    }

    async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.inner.describe(cx).await
    }

    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        let _ = (cx, sql, binds);
        Err(DbError::Internal(
            "metadata connection refuses untagged SQL; use CatalogQueryId".to_owned(),
        ))
    }

    async fn query_rows_with_provenance(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        provenance: ReadQueryProvenance,
        serialize_opts: Option<&SerializeOptions>,
    ) -> Result<Vec<OracleRow>, DbError> {
        let (danger, observed_scn) = self.before_query(cx, sql, provenance).await?;
        match self
            .inner
            .query_rows_with_provenance(cx, sql, binds, provenance, serialize_opts)
            .await
        {
            Ok(rows) => {
                self.after_query(sql, &danger, AuditOutcome::Succeeded, observed_scn, None)?;
                Ok(rows)
            }
            Err(err) => {
                // `before_query` admitted only a closed CatalogQueryId, so
                // this failure came from server-composed SQL rather than the
                // caller's statement and must not be classified as caller syntax.
                let err = err.server_sql_origin();
                let envelope = err.clone().into_envelope();
                self.after_query(
                    sql,
                    &danger,
                    AuditOutcome::Failed,
                    observed_scn,
                    Some(&envelope),
                )?;
                Err(err)
            }
        }
    }

    async fn query_rows_with_serialize_options(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        serialize_opts: &SerializeOptions,
    ) -> Result<Vec<OracleRow>, DbError> {
        let _ = (cx, sql, binds, serialize_opts);
        Err(DbError::Internal(
            "metadata connection refuses untagged SQL; use CatalogQueryId".to_owned(),
        ))
    }

    async fn query_rows_named(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[(String, OracleBind)],
    ) -> Result<Vec<OracleRow>, DbError> {
        let _ = (cx, sql, binds);
        Err(DbError::Internal(
            "metadata connection refuses untagged named SQL".to_owned(),
        ))
    }

    async fn query_rows_named_with_serialize_options(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[(String, OracleBind)],
        serialize_opts: &SerializeOptions,
    ) -> Result<Vec<OracleRow>, DbError> {
        let _ = (cx, sql, binds, serialize_opts);
        Err(DbError::Internal(
            "metadata connection refuses untagged named SQL".to_owned(),
        ))
    }

    async fn query_optional_row(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Option<OracleRow>, DbError> {
        let _ = (cx, sql, binds);
        Err(DbError::Internal(
            "metadata connection refuses untagged optional-row SQL".to_owned(),
        ))
    }

    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        Err(DbError::Internal(
            "generated-read connection refuses execute on a read-only tool path".to_owned(),
        ))
    }

    fn call_timeout(&self) -> Result<Option<Duration>, DbError> {
        self.inner.call_timeout()
    }

    fn set_call_timeout(&self, timeout: Option<Duration>) -> Result<(), DbError> {
        self.inner.set_call_timeout(timeout)
    }

    async fn commit(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.commit(cx).await
    }

    async fn rollback(&self, cx: &Cx) -> Result<(), DbError> {
        self.inner.rollback(cx).await
    }
}

mod read_only_backstop;
pub(super) use read_only_backstop::ReadOnlyBackstop;

/// A read admitted by the semantic gate: the resolved relations, the final
/// classifier decision, and the FGA evidence the admission rests on.
pub(super) struct ResolvedRead {
    pub(super) relations: Vec<ResolvedObject>,
    pub(super) decision: GuardDecision,
    pub(super) fga_evidence: FgaEvidence,
    pub(super) relation_security: Vec<RelationSecurityObservation>,
    pub(super) view_proofs: Vec<oraclemcp_audit::AuditViewProof>,
    /// Owner and name of every object the proof followed, views included.
    pub(super) view_objects: Vec<(String, String)>,
}

/// Per-read proof policy supplied by the active dispatcher profile.
pub(super) struct ReadProofPolicy<'a> {
    pub(super) fga_evidence: FgaEvidencePolicy,
    pub(super) require_security_feature_evidence: bool,
    pub(super) trusted_views: &'a [String],
    /// Proves trusted VPD policy functions; None keeps every policy Unknown.
    pub(super) policy_functions: Option<&'a dyn oraclemcp_db::PolicyFunctionProver>,
}

/// Bind a special read path's view admission before it can submit caller SQL.
/// PENDING records admission only; it makes no claim about fetch completion.
pub(super) async fn append_view_proof_admission_audit(
    cx: &Cx,
    conn: &dyn OracleConnection,
    ctx: AuditEntryCtx<'_>,
    tool: &str,
    sql: &str,
    proofs: &[oraclemcp_audit::AuditViewProof],
) -> Result<(), ErrorEnvelope> {
    if proofs.is_empty() || ctx.auditor.is_none() {
        return Ok(());
    }
    let mut evidence = collect_read_audit_db_evidence(cx, ctx.auditor, conn)
        .await?
        .unwrap_or_default();
    evidence.view_proofs = proofs.to_vec();
    append_audit(
        AuditEntryCtx {
            db_evidence: Some(&evidence),
            impact: None,
            ..ctx
        },
        tool,
        sql,
        "READ_ONLY",
        None,
        AuditOutcome::Pending,
    )
}

/// The served engine's read-shape fallback for statements sqlparser cannot
/// parse (pvlqq.10.18). Engine-free builds have none, so their parse failures
/// stay refused.
fn read_shape_oracle() -> Option<Arc<dyn StatementShapeOracle>> {
    #[cfg(feature = "plsql-intelligence")]
    {
        Some(Arc::new(crate::read_shape_oracle::EngineReadShapeOracle))
    }
    #[cfg(not(feature = "plsql-intelligence"))]
    {
        None
    }
}

/// `classifier` with the read-shape fallback bound, when one exists.
fn with_read_shape(classifier: Classifier) -> Classifier {
    match read_shape_oracle() {
        Some(oracle) => classifier.with_shape_oracle(oracle),
        None => classifier,
    }
}

/// Resolve relation identities for EXPLAIN's hard-parse closure before the
/// ordinary purity proof can return a less specific policy refusal.
pub(super) async fn resolve_hard_parse_relations(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    sql: &str,
) -> Result<Vec<ResolvedObject>, ErrorEnvelope> {
    let plan = semantic_read_plan_checked_with_shape(sql, read_shape_oracle().as_deref())
        .map_err(|error| unresolved_semantic_read(error.as_str()))?;
    resolve_semantic_read_relations(cx, conn, cache, &plan)
        .await
        .map_err(|error| match error {
            ReadPlanProofError::Database(error) => error.into_envelope(),
            ReadPlanProofError::MissingRelation(name) => missing_semantic_relation(&name),
            ReadPlanProofError::MissingColumn(name) => missing_semantic_column(&name),
            ReadPlanProofError::Unproven(reason) => unresolved_semantic_read(reason),
            ReadPlanProofError::ShadowedBuiltin(name) => shadowed_builtin(&name),
            ReadPlanProofError::FgaHandlerAutonomous => fga_refusal("fga_handler_autonomous"),
            ReadPlanProofError::FgaEvidenceUnknown => fga_refusal("fga_evidence_unknown"),
        })
}

/// Resolve each lexical read block under its own live catalog scope. The
/// classifier receives the exact per-object proof, so an inner view or VPD
/// table cannot borrow a clean outer table's verdict.
pub(super) async fn resolve_query_block_read_with_security_policy(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    sql: &str,
    verified_local_vector_embedding: bool,
    policy: ReadProofPolicy<'_>,
) -> Result<ResolvedRead, ErrorEnvelope> {
    resolve_query_block_read_with_routines(
        cx,
        conn,
        cache,
        sql,
        verified_local_vector_embedding,
        policy,
        None,
    )
    .await
}

async fn resolve_query_block_read_with_routines(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    sql: &str,
    verified_local_vector_embedding: bool,
    policy: ReadProofPolicy<'_>,
    routines: Option<Arc<dyn oraclemcp_guard::SideEffectOracle>>,
) -> Result<ResolvedRead, ErrorEnvelope> {
    let routines = routines.unwrap_or_else(|| Arc::new(oraclemcp_guard::UnknownOracle));
    let precheck = with_read_shape(
        Classifier::engine_free_baseline(ClassifierConfig::new())
            .with_oracle(Arc::clone(&routines)),
    );
    let initial = if verified_local_vector_embedding {
        precheck.classify_verified_local_vector_embedding(sql)
    } else {
        precheck.classify(sql)
    };
    ensure_read_only_decision(initial).map_err(|error| attach_parameterization_hint(error, sql))?;
    let plan = semantic_read_plan_checked_with_shape(sql, precheck.shape_oracle().as_deref())
        .map_err(|error| unresolved_semantic_read(error.as_str()))?;
    let proof = prove_semantic_read_plan(
        cx,
        conn,
        cache,
        &plan,
        policy.fga_evidence,
        policy.trusted_views,
        policy.policy_functions,
    )
    .await
    .map_err(|error| match error {
        ReadPlanProofError::Database(error) => error.into_envelope(),
        ReadPlanProofError::MissingRelation(name) => missing_semantic_relation(&name),
        ReadPlanProofError::MissingColumn(name) => missing_semantic_column(&name),
        ReadPlanProofError::Unproven(reason) => unresolved_semantic_read(reason),
        ReadPlanProofError::ShadowedBuiltin(name) => shadowed_builtin(&name),
        ReadPlanProofError::FgaHandlerAutonomous => fga_refusal("fga_handler_autonomous"),
        ReadPlanProofError::FgaEvidenceUnknown => fga_refusal("fga_evidence_unknown"),
    })?;
    let relations = proof.relations.clone();
    let fga_evidence = proof.fga_evidence;
    let relation_security = proof.relation_security.clone();
    let view_objects = proof
        .view_proofs
        .iter()
        .map(|proof| (proof.identity.owner.clone(), proof.identity.name.clone()))
        .collect();
    let view_proofs = if proof
        .view_proofs
        .iter()
        .any(|proof| proof.basis != oraclemcp_db::ViewProofBasis::ProvenRelation)
    {
        proof
            .view_proofs
            .iter()
            .map(|proof| oraclemcp_audit::AuditViewProof {
                identity_hash: proof.identity_hash.clone(),
                source_hash: proof.source_hash.clone(),
                dependency_hash: proof.dependency_hash.clone(),
                basis: match proof.basis {
                    oraclemcp_db::ViewProofBasis::TrustedSource => "trusted_source",
                    oraclemcp_db::ViewProofBasis::ObjectOracleMaintained => {
                        "object_oracle_maintained"
                    }
                    oraclemcp_db::ViewProofBasis::OwnerOracleMaintained => {
                        "owner_oracle_maintained"
                    }
                    oraclemcp_db::ViewProofBasis::ProvenRelation => "proven_relation",
                }
                .to_owned(),
            })
            .collect()
    } else {
        Vec::new()
    };
    if policy.require_security_feature_evidence
        && let Some(observation) = relation_security.iter().find(|observation| {
            observation.ols == RelationSecurityState::Unavailable
                || observation.ras == RelationSecurityState::Unavailable
                || observation.redaction == RelationSecurityState::Unavailable
        })
    {
        let feature = if observation.ols == RelationSecurityState::Unavailable {
            RelationSecurityFeature::Ols
        } else if observation.ras == RelationSecurityState::Unavailable {
            RelationSecurityFeature::Ras
        } else {
            RelationSecurityFeature::Redaction
        };
        return Err(
            DbError::from(RelationSecurityProofError::VisibilityUnknown {
                feature,
                observation: observation.clone(),
            })
            .into_envelope(),
        );
    }
    let classifier = with_read_shape(
        Classifier::new(ClassifierConfig::new().with_unresolved_qualified_calls_guarded())
            .with_oracle(Arc::new(super::served_classifier::ReadAndRoutineOracle {
                read: proof,
                routines,
            }))
            .with_statement_unknown_guarded(),
    );
    let decision = if verified_local_vector_embedding {
        classifier.classify_verified_local_vector_embedding(sql)
    } else {
        classifier.classify(sql)
    };
    ensure_read_only_decision(decision.clone())
        .map_err(|error| attach_parameterization_hint(error, sql))?;
    Ok(ResolvedRead {
        relations,
        decision,
        fga_evidence,
        relation_security,
        view_proofs,
        view_objects,
    })
}

/// The SQL a read outside `oracle_query` runs under the policy of the profile it reads.
fn govern_read_sql(
    scope: &PolicyScope<'_>,
    sql: &str,
    session: &SessionLevelState,
) -> Result<String, ErrorEnvelope> {
    let base = READ_PRECHECK_CLASSIFIER.classify(sql);
    let admission = scope.admit_read(&READ_PRECHECK_CLASSIFIER, &base, sql, session)?;
    Ok(admission.effective_sql.unwrap_or_else(|| sql.to_owned()))
}

fn shadowed_builtin(name: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::ForbiddenStatement,
        format!(
            "{name} is the name of a function, type or synonym in this database, which Oracle can call here, and its effects are not proven"
        ),
    )
    .with_structured_reason(
        StructuredReason::new(ReasonCategory::UnprovenSideEffect).with_offending_construct(name),
    )
    .with_next_step(format!(
        "leave {name} out, or have the owner rename the function"
    ))
}

fn fga_refusal(code: &'static str) -> ErrorEnvelope {
    // An autonomous handler is a property of the table. Unknown evidence
    // refuses either because the profile sets require_fga_evidence and the
    // account cannot read ALL_AUDIT_POLICIES (doctor: fga_catalog_unreadable),
    // or because the catalog read failed for another reason (R36).
    let next_step = match code {
        "fga_evidence_unknown" => format!(
            "FGA evidence could not be proven. If `oraclemcp doctor --online` reports \
             fga_catalog_unreadable, the account cannot read ALL_AUDIT_POLICIES and this \
             profile sets require_fga_evidence = true: {}",
            oraclemcp_core::doctor::FGA_CATALOG_REMEDIATION
        ),
        _ => "remove the FGA handler or use a different ordinary table without user-code \
              audit conditions"
            .to_owned(),
    };
    ErrorEnvelope::new(
        ErrorClass::ForbiddenStatement,
        format!("read-only server refused FGA read dependency: {code}"),
    )
    .with_structured_reason(
        StructuredReason::new(ReasonCategory::UnprovenSideEffect).with_offending_construct(code),
    )
    .with_next_step(next_step)
}

/// `oracle_query` request, parsed and classified ONCE up front (A3/perf).
///
/// The dispatcher previously parsed `QueryArgs` twice and ran the
/// mark+classify pipeline on each of the read-only backstop path and the read
/// handler path — six classifier runs per call, all under the held
/// per-connection lock. This carries the single parse, the single marked
/// `executed_sql` (classified == executed), and the single read-only gate
/// result so both paths reuse them. Behavior is identical to the prior code.
pub(super) struct ReadExecutionPlan {
    engine_proof: Option<Arc<super::served_classifier::PreparedClassifier>>,
    pub(super) args: QueryArgs,
    /// The served tool that owns this query's audit record.
    pub(super) audit_tool: String,
    /// The audit-marked SQL actually executed (== the text that was classified).
    pub(super) executed_sql: String,
    /// The read-only gate verdict for `executed_sql`, computed once.
    pub(super) gate: Result<(), ErrorEnvelope>,
    /// The exact semantic classification that produced `gate`. It becomes
    /// audit evidence only after a signed record exists; it never comes from a
    /// client request and never authorizes execution.
    pub(super) verdict_certificate: Option<VerdictCertificate>,
    /// K9: the validated flashback target (if any). It is NOT part of the
    /// classifier input or the executed SQL text — the proven `executed_sql`
    /// runs unchanged inside a `DBMS_FLASHBACK` session window when this is set.
    pub(super) as_of: Option<AsOf>,
    /// Resolved relation evidence from the same semantic gate that admitted the
    /// read. Used only to attach VPD/RLS observation metadata to the result.
    pub(super) rls_vpd_relations: Vec<ResolvedObject>,
    /// Exact object identities used by the admitted SQL, retained for the
    /// optimizer hard-parse callback closure before any EXPLAIN.
    pub(super) hard_parse_relations: Vec<ResolvedObject>,
    /// Arc N: the proof of what the profile's policy took away, attached to the
    /// response so a client (and the operator console) can see that it applied.
    pub(super) policy: Option<Value>,
    /// R36: the FGA evidence the gate admitted this read on. Meaningful only
    /// when `gate` is `Ok`.
    pub(super) fga_evidence: FgaEvidence,
    /// OLS/RAS/Redaction evidence bound to every resolved relation.
    pub(super) relation_security: Vec<RelationSecurityObservation>,
    /// Signed audit commitments from this exact admission's view proof.
    pub(super) view_proofs: Vec<oraclemcp_audit::AuditViewProof>,
    /// R36 evidence admitted under the profile observation policy.
    pub(super) hard_parse_observations: Vec<&'static str>,
}

/// A read admitted by the current semantic and catalog proof.
///
/// No caller outside this module can construct the token or reach the
/// execution step without a successful verdict.
///
/// The constructor itself must remain private. Pin the diagnostic so a
/// missing import or an inaccessible argument type cannot satisfy this test.
///
/// ```compile_fail,E0624
/// use oraclemcp::dispatch::AdmittedRead;
/// let _ = AdmittedRead::new;
/// ```
///
/// The fields must also remain private; mention every field to avoid a
/// missing-field diagnostic accidentally standing in for privacy.
///
/// ```compile_fail,E0451
/// use oraclemcp::dispatch::AdmittedRead;
/// fn inspect(read: AdmittedRead) {
///     let AdmittedRead { plan: _, provenance: _ } = read;
/// }
/// ```
pub struct AdmittedRead {
    plan: ReadExecutionPlan,
    provenance: ReadQueryProvenance,
}

impl AdmittedRead {
    fn new(
        plan: ReadExecutionPlan,
        provenance: ReadQueryProvenance,
    ) -> Result<Self, ErrorEnvelope> {
        plan.gate.as_ref().map_err(Clone::clone)?;
        Ok(Self { plan, provenance })
    }

    pub(super) fn into_parts(self) -> (ReadExecutionPlan, ReadQueryProvenance) {
        (self.plan, self.provenance)
    }
}

/// SQL assembled by the server over named application objects.
///
/// The SQL and object identities are evidence inputs, not a grant: this type
/// must pass the same semantic proof as caller SQL before it can execute.
pub struct ServerSql {
    sql: String,
    objects: Vec<ResolvedObject>,
}

impl ServerSql {
    /// Carry server-built text and the objects from which it was constructed.
    pub fn new(sql: String, objects: Vec<ResolvedObject>) -> Self {
        Self { sql, objects }
    }

    /// SQL text to submit to the normal read admission pipeline.
    pub fn sql(&self) -> &str {
        &self.sql
    }

    /// The object identities supplied by the builder, never trusted alone.
    pub fn objects(&self) -> &[ResolvedObject] {
        &self.objects
    }
}

/// A preview-DML witness whose exact SQL passed the same semantic read proof
/// as a caller query before the sandbox starts. Only this module can construct
/// it, and both before/after fetches use its unchanged SQL and binds.
pub(super) struct AdmittedWitnessRead {
    sql: String,
    binds: Vec<OracleBind>,
}

/// A preview witness as the caller wrote it, with the policy it is read under.
pub(super) struct WitnessRequest<'a> {
    pub(super) sql: &'a str,
    pub(super) binds: Vec<OracleBind>,
    pub(super) active_profile: Option<&'a str>,
    pub(super) policy_scope: PolicyScope<'a>,
    pub(super) session: &'a SessionLevelState,
}

impl AdmittedWitnessRead {
    pub(super) async fn admit(
        cx: &Cx,
        conn: &dyn OracleConnection,
        cache: &OracleCatalogResolverCache,
        request: WitnessRequest<'_>,
    ) -> Result<Self, ErrorEnvelope> {
        let WitnessRequest {
            sql,
            binds,
            active_profile,
            policy_scope,
            session,
        } = request;
        let policy_sql = govern_read_sql(&policy_scope, sql, session)?;
        let sql = with_audit_marker(&policy_sql, active_profile, "oracle_preview_dml");
        // A preview-DML witness belongs to the write ladder, which R36 leaves
        // unchanged: it still requires proven FGA evidence.
        let read = resolve_query_block_read_with_security_policy(
            cx,
            conn,
            cache,
            &sql,
            false,
            ReadProofPolicy {
                fga_evidence: FgaEvidencePolicy::RequireProof,
                require_security_feature_evidence: true,
                trusted_views: &[],
                policy_functions: None,
            },
        )
        .await?;
        policy_scope.ensure_read_seen(&policy_sql, &read)?;
        Ok(Self { sql, binds })
    }

    pub(super) async fn fetch(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        caps: QueryCaps,
    ) -> Result<oraclemcp_db::QueryResponse, ErrorEnvelope> {
        read_query(
            cx,
            conn,
            &self.sql,
            &self.binds,
            caps,
            0,
            &SerializeOptions::default(),
        )
        .await
        .map_err(DbError::into_envelope)
    }
}

/// E3/E3b: materialize the bounded full result of a read query as an
/// `oracle-export://{id}` resource and return a `resource_link` result (no
/// inlined rows). Fetches up to [`MAX_QUERY_EXPORT_ROWS`] at `offset`; rows
/// beyond that are dropped and the export is flagged truncated with a next hint.
#[allow(clippy::too_many_arguments)]
async fn export_query_to_resource(
    cx: &Cx,
    conn: &dyn OracleConnection,
    executed_sql: &str,
    a: &QueryArgs,
    binds: &[OracleBind],
    offset: usize,
    active_profile: Option<&str>,
    export_access: &QueryExportAccess,
    exports: Option<&oraclemcp_core::ExportRegistry>,
    as_of: Option<&AsOf>,
    result_masking: Option<&ResultMaskingPolicy>,
    auditor: Option<&Auditor>,
    audit_subject: &AuditSubject,
) -> Result<Value, ErrorEnvelope> {
    let requested_format = a.export_format.map(|format| match format {
        super::args::ExportFormat::Csv => "csv",
        super::args::ExportFormat::Json => "json",
    });
    let format = oraclemcp_core::ExportFormat::parse(requested_format)
        .ok_or_else(|| invalid_args("export_format must be \"csv\" or \"json\""))?;
    let Some(exports) = exports else {
        return Err(ErrorEnvelope::new(
            ErrorClass::RuntimeStateRequired,
            "result export is not enabled in this server instance",
        )
        .with_next_step("retry without export=true to page the result inline"));
    };

    // Fetch up to the export ceiling in one window. The byte cap is raised to
    // the export ceiling so the row cap (not the inline byte cap) governs.
    let caps = QueryCaps {
        max_rows: MAX_QUERY_EXPORT_ROWS,
        max_result_bytes: oraclemcp_core::export::MAX_EXPORT_BYTES,
    };
    let serialize_opts = query_serialize_options_from_args_with_policy(a, result_masking);
    // K9: an export honors the flashback target too — the SAME proven SQL is
    // materialized as of the requested snapshot.
    let mut response = match as_of {
        Some(as_of) => {
            read_query_as_of(
                cx,
                conn,
                executed_sql,
                binds,
                caps,
                offset,
                &serialize_opts,
                as_of,
            )
            .await
        }
        None => read_query(cx, conn, executed_sql, binds, caps, offset, &serialize_opts).await,
    }
    .map_err(DbError::into_envelope)?;
    bind_result_masking_audit(
        cx,
        conn,
        auditor,
        audit_subject,
        "oracle_query",
        executed_sql,
        &mut response,
    )
    .await?;
    let response_value = serde_json::to_value(&response).unwrap_or(Value::Null);
    let more_rows = response.truncated;
    let next_cursor = response.next_cursor.as_deref().map(|offset| {
        let binding = query_cursor_binding(&a.sql, active_profile);
        oraclemcp_core::sign_token(QUERY_CURSOR_SCOPE, offset, &[&binding])
    });

    let (columns, rows) = query_value_to_export_rows(&response_value);
    let access = oraclemcp_core::ExportAccess::new(
        active_profile,
        &export_access.principal_key,
        export_access.scopes.as_deref(),
    );
    let handle = exports
        .create(
            &columns,
            &rows,
            format,
            access,
            oraclemcp_core::export::DEFAULT_EXPORT_TTL,
        )
        .map_err(|_| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                "query result could not be materialized within export limits",
            )
            .with_next_step("retry with export=false and page the result inline")
        })?;

    tracing::info!(
        export_uri = %handle.uri,
        format = ?handle.format,
        rows = handle.row_count,
        bytes = handle.byte_size,
        truncated = handle.truncated || more_rows,
        profile = active_profile.unwrap_or(""),
        "oracle_query materialized a large result as an export resource"
    );

    Ok(json!({
        "export": {
            "uri": handle.uri,
            "mime_type": handle.mime_type,
            "format": match handle.format {
                oraclemcp_core::ExportFormat::Csv => "csv",
                oraclemcp_core::ExportFormat::Json => "json",
            },
            "byte_size": handle.byte_size,
            "row_count": handle.row_count,
            "truncated": handle.truncated || more_rows,
        },
        "resource_link": {
            "type": "resource_link",
            "uri": handle.uri,
            "name": "oracle_query export",
            "mimeType": handle.mime_type,
            "description": "Materialized query result. Fetch with resources/read; bound to the originating principal and exact scope grant, and expires.",
        },
        "columns": columns,
        "row_count": handle.row_count,
        "inlined": false,
        "next_cursor": next_cursor,
        "next_step": if handle.truncated || more_rows {
            "The export was capped; re-run with the returned next_cursor to export the next window."
        } else {
            "Fetch the full result via resources/read on the export uri."
        },
    }))
}

pub(super) struct GuardedReadExecutor<'a> {
    dispatcher: &'a OracleDispatcher,
    impact_count: Option<&'a std::sync::OnceLock<u64>>,
}

impl std::ops::Deref for GuardedReadExecutor<'_> {
    type Target = OracleDispatcher;

    fn deref(&self) -> &Self::Target {
        self.dispatcher
    }
}

impl<'a> GuardedReadExecutor<'a> {
    pub(super) fn new(dispatcher: &'a OracleDispatcher) -> Self {
        Self {
            dispatcher,
            impact_count: None,
        }
    }

    pub(super) fn for_impact_count(
        dispatcher: &'a OracleDispatcher,
        count: &'a std::sync::OnceLock<u64>,
    ) -> Self {
        Self {
            dispatcher,
            impact_count: Some(count),
        }
    }

    /// Apply the profile's opt-in only to the separate metadata pool. The
    /// request's scoped level carries its TTL and OAuth ceiling to checkout.
    pub(super) fn metadata_scope(
        &self,
        cx: &Cx,
        state: &DispatcherState,
        level: &SessionLevelState,
    ) -> Result<Option<oraclemcp_db::MetadataReadOnlyScope>, ErrorEnvelope> {
        let enabled = state
            .profile_generation
            .as_ref()
            .and_then(|lease| {
                lease
                    .config()
                    .and_then(|config| config.profile(lease.profile()))
            })
            .is_some_and(|profile| profile.metadata_read_only_transaction());
        if !enabled {
            return Ok(None);
        }
        state.stateless_conn.as_ref().map_or(Ok(None), |pool| {
            pool.metadata_read_only_scope(cx, level.clone())
                .map_err(DbError::into_envelope)
        })
    }

    /// Open a fresh profile session for optimizer-cost work. The pinned
    /// request connection may already be inside Oracle's READ ONLY transaction;
    /// using a separately connected session keeps the diagnostic PLAN_TABLE
    /// write outside that transaction without weakening its backstop.
    async fn open_query_cost_metadata_session(
        &self,
        cx: &Cx,
        state: &DispatcherState,
        request_budget: &RequestBudget,
    ) -> Result<Option<Box<dyn OracleConnection>>, ErrorEnvelope> {
        let (Some(connector), Some(generation)) =
            (self.connector.as_ref(), state.profile_generation.as_ref())
        else {
            return Ok(None);
        };
        let open_and_release_pool = async {
            let bundle = connector(cx, generation).await?;
            let (session, stateless) = bundle.into_parts();
            if let Some(stateless) = stateless {
                // The profile connector opens the full runtime bundle, including
                // its stateless pool. Cost estimation needs only the isolated
                // session; dropping an unused pool skips its async Oracle-session
                // cleanup and leaks its idle physical sessions.
                if let Err(error) = close_query_cost_metadata_session(cx, Some(stateless)).await {
                    // The metadata session is already open even though closing
                    // the unused pool failed. Try to close it under the same
                    // request budget before propagating that error.
                    let _ = close_query_cost_metadata_session(cx, Some(session)).await;
                    return Err(error);
                }
            }
            Ok(session)
        };
        await_request_bounded(
            cx,
            request_budget,
            open_and_release_pool,
            "query-cost metadata session acquisition",
        )
        .await
        .map(Some)
        .map_err(DbError::into_envelope)
    }

    /// Admit server-generated application SQL through the same proof as a
    /// caller query, retaining the generated tool's audit identity.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_server_read(
        &self,
        cx: &Cx,
        state: &mut DispatcherState,
        context: DispatchContext<'_>,
        audit_tool: &str,
        mut args: Value,
        server_sql: ServerSql,
        request_budget: RequestBudget,
        request_subject: &AuditSubject,
        sql_policy: Option<SqlPolicyConfig>,
        current_schema: Option<String>,
        scoped_level: &SessionLevelState,
    ) -> Result<Value, ErrorEnvelope> {
        let Value::Object(ref mut fields) = args else {
            return Err(invalid_args("server read arguments must be an object"));
        };
        fields.insert("sql".to_owned(), Value::String(server_sql.sql));
        self.run_caller_read(
            cx,
            state,
            context,
            "oracle_query",
            args,
            request_budget,
            request_subject,
            sql_policy,
            current_schema,
            scoped_level,
            audit_tool,
            ReadQueryProvenance::ServerRead,
        )
        .await
    }

    /// Run a closed catalog query after checking its bind schema.
    #[expect(dead_code, reason = "T1.2b migrates the remaining dictionary tools")]
    pub(super) async fn run_catalog(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        id: oraclemcp_db::CatalogQueryId,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        oraclemcp_db::run_catalog_query(cx, conn, id, binds).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_caller_read(
        &self,
        cx: &Cx,
        state: &mut DispatcherState,
        context: DispatchContext<'_>,
        name: &str,
        args: Value,
        request_budget: RequestBudget,
        request_subject: &AuditSubject,
        sql_policy: Option<SqlPolicyConfig>,
        current_schema: Option<String>,
        scoped_level: &SessionLevelState,
        tool: &str,
        provenance: ReadQueryProvenance,
    ) -> Result<Value, ErrorEnvelope> {
        let (mut prepared, semantic_metadata) = {
            let audit_tool = tool.to_owned();
            let (parsed, semantic_metadata) = if tool == "oracle_semantic_search" {
                let result_masking = self.result_masking_policy()?;
                let (parsed, metadata) = semantic_search_as_query_args(
                    cx,
                    state.conn.as_ref(),
                    result_masking.as_ref(),
                    name,
                    args,
                )
                .await?;
                (parsed, Some(metadata))
            } else {
                (parse_args::<QueryArgs>(name, args)?, None)
            };
            let verified_local_vector_embedding = semantic_metadata
                .as_ref()
                .is_some_and(|metadata| metadata.verified_local_vector_embedding);
            // K9: validate the STRUCTURED as_of one-of and build the
            // flashback target BEFORE any classification or I/O (both-set /
            // empty -> typed refusal). The base SELECT below is classified
            // UNCHANGED — as_of never enters the classifier input, it only
            // selects WHICH committed snapshot the proven read observes.
            let as_of = query_as_of_from_args(parsed.as_of.as_ref())?;
            let _ = parsed
                .binds
                .iter()
                .map(json_to_bind)
                .collect::<Result<Vec<_>, _>>()?;
            if parsed.streaming && parsed.export {
                return Err(invalid_args(
                    "streaming and export are mutually exclusive: choose incremental delivery OR a single export resource",
                ));
            }
            if parsed.streaming && as_of.is_some() {
                return Err(invalid_args(
                    "streaming and as_of are mutually exclusive: page the flashback read with its cursor",
                ));
            }
            if as_of.is_some() {
                // Arc I: DBMS_FLASHBACK cannot be enabled inside a
                // transaction, so the flashback read resets the pinned
                // session — erasing the reversible workspace's savepoints and
                // every statement held above them.
                ensure_workspace_closed(
                    &state.checkpoints,
                    "an as_of (flashback) read (it resets the session transaction)",
                )?;
            }
            // Arc N on the read path. A deny refuses the read here; a
            // predicate narrowing REWRITES it — that is what row-level policy
            // IS — and the rewritten candidate has already re-entered the
            // classifier (SEC-1). The candidate is then re-marked and put
            // through the SAME semantic read gate as any other statement, so a
            // rewrite can never widen what the read path admits.
            let engine_proof = Arc::new(
                state
                    .profile_classifier
                    .prepare(cx, state.conn.as_ref(), &state.catalog_cache, &parsed.sql)
                    .await,
            );
            let read_precheck = with_read_shape(engine_proof.precheck.clone());
            let base_decision = if verified_local_vector_embedding {
                read_precheck.classify_verified_local_vector_embedding(&parsed.sql)
            } else {
                read_precheck.classify(&parsed.sql)
            };
            let policy_scope = PolicyScope {
                policy: sql_policy.as_ref(),
                current_schema: current_schema.as_deref(),
                principal: context.principal_key(),
            };
            let policy = policy_scope.admit_read(
                &engine_proof.precheck,
                &base_decision,
                &parsed.sql,
                scoped_level,
            )?;
            let policy_sql = policy
                .effective_sql
                .clone()
                .unwrap_or_else(|| parsed.sql.clone());
            let executed_sql =
                with_audit_marker(&policy_sql, state.active_profile.as_deref(), &audit_tool);
            // A guarded UDF may be refused by the ordinary READ_ONLY
            // classifier before the configured cost gate is reached. When a
            // caller explicitly asks for a decisive cost, prove the hard-parse
            // closure first so callback risk is reported as unavailable and
            // cannot be mistaken for a cost-backed read.
            let cost_gate_requested = parsed.max_query_cost.is_some()
                || self.max_query_cost()?.is_some()
                || self.cumulative_query_cost_budget()?.is_some();
            if cost_gate_requested && super::is_read_query_candidate(&policy_sql) {
                let relations = resolve_hard_parse_relations(
                    cx,
                    state.conn.as_ref(),
                    &state.catalog_cache,
                    &policy_sql,
                )
                .await?;
                let closure = super::prove_hard_parse_effect_closure(
                    cx,
                    state.conn.as_ref(),
                    &policy_sql,
                    &relations,
                )
                .await;
                if !closure.is_admitted()
                    || (closure.requires_observation() && state.require_hard_parse_evidence)
                {
                    return Err(query_cost_unavailable(
                        closure.reason().unwrap_or("callback_unprovable"),
                    ));
                }
            }
            let policy_functions = state
                .profile_classifier
                .policy_function_prover(&state.catalog_cache);
            let classified = resolve_query_block_read_with_routines(
                cx,
                state.conn.as_ref(),
                &state.catalog_cache,
                &executed_sql,
                verified_local_vector_embedding,
                super::read_proof_policy(
                    if tool == "impact_probe" {
                        FgaEvidencePolicy::RequireProof
                    } else {
                        state.fga_evidence_policy
                    },
                    tool == "impact_probe" || state.require_security_feature_evidence,
                    state.trusted_views.as_ref(),
                    policy_functions.as_deref(),
                ),
                Some(Arc::clone(&engine_proof.oracle)),
            )
            .await
            .and_then(|read| {
                policy_scope.ensure_read_seen(&policy_sql, &read)?;
                policy_scope.ensure_routine_reads_seen(&engine_proof)?;
                Ok(read)
            });
            let (
                gate,
                verdict_certificate,
                rls_vpd_relations,
                fga_evidence,
                relation_security,
                view_proofs,
            ) = match classified {
                Ok(read) => (
                    Ok(()),
                    Some(read.decision.verdict_certificate().clone()),
                    read.relations,
                    read.fga_evidence,
                    read.relation_security,
                    read.view_proofs,
                ),
                Err(error) => (
                    Err(error),
                    None,
                    Vec::new(),
                    FgaEvidence::Proven,
                    Vec::new(),
                    Vec::new(),
                ),
            };
            let hard_parse_relations = rls_vpd_relations.clone();
            (
                ReadExecutionPlan {
                    engine_proof: Some(engine_proof),
                    args: parsed,
                    audit_tool,
                    executed_sql,
                    gate,
                    verdict_certificate,
                    as_of,
                    rls_vpd_relations,
                    hard_parse_relations,
                    policy: policy.attachment.clone(),
                    fga_evidence,
                    relation_security,
                    view_proofs,
                    hard_parse_observations: Vec::new(),
                },
                semantic_metadata,
            )
        };
        request_budget.enforce(cx).map_err(DbError::into_envelope)?;

        // A1: lazily ensure SET TRANSACTION READ ONLY is in force so a
        // MISCLASSIFIED write would still hit ORA-01456 from the engine.
        // `ensure_armed` is a no-op when the effective level is above
        // READ_ONLY (a write may be authorized) or when already armed (no
        // per-read round trip), and it fails closed if the statement cannot
        // apply.
        //
        // Guard-before-I/O: consult the single read-only gate computed above
        // and only arm when it passes. A refused statement therefore never
        // issues the backstop round trip (or any DB I/O); the read below
        // reuses the same verdict to surface the identical structured
        // refusal. The arm uses a disjoint &mut split of the guard's fields.
        if prepared.gate.is_ok() {
            let cost_limit =
                effective_query_cost_limit(self.max_query_cost()?, prepared.args.max_query_cost);
            let cumulative_policy = self.cumulative_query_cost_budget()?;
            let budget_profile = state
                .active_profile
                .clone()
                .unwrap_or_else(|| "standalone".to_owned());
            let budget_principal = context
                .principal_key()
                .unwrap_or(oraclemcp_core::STDIO_EXPORT_PRINCIPAL)
                .to_owned();
            let configured_plan_table = self.profile_drain.accepted_config().and_then(|config| {
                state
                    .active_profile
                    .as_deref()
                    .and_then(|profile| config.profile(profile))
                    .and_then(|profile| profile.explain_plan_table.clone())
            });
            let require_hard_parse_evidence = state.require_hard_parse_evidence;
            let require_query_cost_estimate = state.require_query_cost_estimate;
            let cost_metadata_session = if cost_limit.is_some() || cumulative_policy.is_some() {
                self.open_query_cost_metadata_session(cx, state, &request_budget)
                    .await?
            } else {
                None
            };
            let DispatcherState {
                conn,
                read_only_backstop,
                checkpoints,
                ..
            } = &mut *state;
            let metadata_quarantine = SyncMutex::new(None);
            let metadata_limits_result = cost_metadata_session.as_deref().map(|metadata_conn| {
                ConnectionLimitGuard::install(
                    cx,
                    metadata_conn,
                    None,
                    None,
                    request_budget.deadline(),
                    Some(request_budget.db_quota()),
                )
            });
            let metadata_limits = match metadata_limits_result {
                Some(Ok(limits)) => Some(limits),
                Some(Err(error)) => {
                    let close_result = if let Some(session) = cost_metadata_session.as_deref() {
                        close_query_cost_metadata_session_ref(cx, session).await
                    } else {
                        Ok(())
                    };
                    if let Err(close_error) = close_result {
                        return Err(DbError::into_envelope(close_error));
                    }
                    return Err(DbError::into_envelope(error));
                }
                None => None,
            };
            let cost_conn = cost_metadata_session
                .as_deref()
                .unwrap_or_else(|| conn.as_ref());
            let gate_result = enforce_query_cost_gate(
                QueryCostGateCtx {
                    cx,
                    conn: cost_conn,
                    auditor: self.auditor.as_deref(),
                    subject: request_subject,
                    session: scoped_level,
                    request_budget: &request_budget,
                    quarantine: if cost_metadata_session.is_some() {
                        &metadata_quarantine
                    } else {
                        &self.quarantine
                    },
                    require_hard_parse_evidence,
                    require_query_cost_estimate,
                },
                &prepared.args,
                &prepared.executed_sql,
                &prepared.hard_parse_relations,
                configured_plan_table.as_deref(),
                cost_limit,
                CumulativeQueryCostGate {
                    profile: &budget_profile,
                    principal: &budget_principal,
                    policy: cumulative_policy.as_ref(),
                    store: self.query_cost_budget_store.as_deref(),
                },
            )
            .await;
            let restore_error = metadata_limits.and_then(|limits| limits.restore().err());
            let close_result = if let Some(session) = cost_metadata_session.as_deref() {
                close_query_cost_metadata_session_ref(cx, session).await
            } else {
                Ok(())
            };
            if let Err(error) = close_result {
                return Err(DbError::into_envelope(error));
            }
            if let Some(error) = restore_error {
                return Err(DbError::into_envelope(error));
            }
            prepared.hard_parse_observations = gate_result?;
            if prepared.as_of.is_some() {
                // K9: a flashback read cannot coexist with the SET
                // TRANSACTION READ ONLY backstop — Oracle refuses
                // DBMS_FLASHBACK.ENABLE inside a transaction (ORA-08183,
                // verified live). The flashback wrapper (`read_query_as_of`)
                // owns the session snapshot, and Oracle itself refuses DML
                // while flashback is enabled, so layer B is preserved by a
                // different DB mechanism. Reset the belief so the NEXT
                // non-flashback read re-arms SET TRANSACTION READ ONLY on a
                // fresh transaction (the wrapper rolls back the session, so
                // any previously-armed read-only transaction is gone).
                read_only_backstop.disarm();
                // Arc I: the flashback wrapper rolls the session back, so
                // Oracle erased every savepoint with it.
                checkpoints.clear();
            } else {
                // Consult the effective level that governs THIS request
                // (scoped_level folds in any OAuth scope, which can only
                // LOWER the level — so this arms at least as often as the
                // unscoped level, never less).
                ensure_read_only_backstop_bounded(
                    cx,
                    conn.as_ref(),
                    read_only_backstop,
                    checkpoints,
                    scoped_level,
                    &request_budget,
                    &self.quarantine,
                )
                .await?;
            }
        }

        let active_profile = state.active_profile.clone();
        // E3/E3b: resolve immutable export ownership before the conn borrow
        // / read closure. HTTP supplies a canonical transport principal;
        // missing means the one-process stdio identity.
        let export_access = QueryExportAccess {
            principal_key: context
                .principal_key()
                .unwrap_or(oraclemcp_core::STDIO_EXPORT_PRINCIPAL)
                .to_owned(),
            scopes: context.scope_grant().map(|grant| grant.0.clone()),
        };
        let conn: &dyn OracleConnection = state.conn.as_ref();
        let policy_attachment = prepared.policy.clone();
        let hard_parse_observations = prepared.hard_parse_observations.clone();
        let admitted = AdmittedRead::new(prepared, provenance)?;
        let mut response = self
            .run_prepared_query(
                cx,
                PreparedQueryRuntime {
                    conn,
                    catalog_cache: &state.catalog_cache,
                    request_budget,
                    active_profile,
                    export_access,
                    request_subject: request_subject.clone(),
                },
                admitted,
            )
            .await?;
        // The proof of what the policy took away rides on the read it governed.
        if let (Some(tightening), Value::Object(map)) = (policy_attachment, &mut response) {
            map.insert("policy".to_owned(), tightening);
        }
        attach_hard_parse_evidence(&mut response, &hard_parse_observations);
        if let (Some(metadata), Value::Object(map)) = (semantic_metadata, &mut response) {
            map.insert(
                "metric".to_owned(),
                Value::String(metadata.metric.to_owned()),
            );
            map.insert("k".to_owned(), json!(metadata.k));
            // F2 does not inspect an execution plan: reporting a boolean
            // here would claim an index decision that this read did not
            // prove. The later capability/index slice can populate it.
            map.insert("used_index".to_owned(), Value::Null);
        }
        Ok(response)
    }

    pub(super) async fn dispatch_query_stream_with_cx(
        &self,
        cx: &Cx,
        context: DispatchContext<'_>,
        name: &str,
        args: Value,
        frames: ToolStreamSender,
    ) -> Result<Value, ErrorEnvelope> {
        let mut request_budget = self.dispatch_request_budget(cx, context)?;
        if let Some(timeout) = explicit_timeout_duration(&args)? {
            request_budget = request_budget.tighten_timeout(timeout);
            request_budget.enforce(cx).map_err(DbError::into_envelope)?;
        }
        self.recycle_pinned_session_if_needed(cx, &request_budget)
            .await?;
        if let Some(quarantine) = self.connection_quarantine()? {
            return Err(self.quarantined_connection_error(&quarantine));
        }

        let delivery = {
            let mut state = self.state.lock(cx).await.map_err(|_| {
                ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
            })?;
            // Arc N: the streaming read is governed by the same policy as the
            // buffered one. A read that escaped the policy just by asking for SSE
            // delivery would be a hole the size of the whole feature.
            let sql_policy = self.sql_policy()?;
            if sql_policy.is_some() && state.current_schema.is_none() {
                let described = describe_conn(cx, state.conn.as_ref())
                    .await
                    .ok()
                    .and_then(|info| info.current_schema);
                state.current_schema = described.map(|schema| schema.to_ascii_uppercase());
            }
            let current_schema = state.current_schema.clone();
            let scoped_level = scoped_session_level(&state.level, context);
            let _metadata_scope = self.metadata_scope(cx, &state, &scoped_level)?;
            if let Some(active_profile) = state.active_profile.as_deref() {
                match state.profile_generation.as_ref() {
                    None => return Err(profile_generation_inactive_error(active_profile)),
                    Some(generation) if generation.is_draining() => {
                        return Err(profile_draining_error(active_profile));
                    }
                    Some(_) => {}
                }
            }
            let mut prepared = {
                let parsed = parse_args::<QueryArgs>(name, args)?;
                if !parsed.streaming {
                    return Err(invalid_args(
                        "streaming dispatch requires oracle_query streaming=true",
                    ));
                }
                let as_of = query_as_of_from_args(parsed.as_of.as_ref())?;
                let _ = parsed
                    .binds
                    .iter()
                    .map(json_to_bind)
                    .collect::<Result<Vec<_>, _>>()?;
                if parsed.export {
                    return Err(invalid_args(
                        "streaming and export are mutually exclusive: choose incremental delivery OR a single export resource",
                    ));
                }
                if as_of.is_some() {
                    return Err(invalid_args(
                        "streaming and as_of are mutually exclusive: page the flashback read with its cursor",
                    ));
                }
                // Arc N on the read path. A deny refuses the read here; a
                // predicate narrowing REWRITES it — that is what row-level policy
                // IS — and the rewritten candidate has already re-entered the
                // classifier (SEC-1). The candidate is then re-marked and put
                // through the SAME semantic read gate as any other statement, so a
                // rewrite can never widen what the read path admits.
                let engine_proof = Arc::new(
                    state
                        .profile_classifier
                        .prepare(cx, state.conn.as_ref(), &state.catalog_cache, &parsed.sql)
                        .await,
                );
                let policy_scope = PolicyScope {
                    policy: sql_policy.as_ref(),
                    current_schema: current_schema.as_deref(),
                    principal: context.principal_key(),
                };
                let policy = policy_scope.admit_read(
                    &engine_proof.precheck,
                    &engine_proof.precheck.classify(&parsed.sql),
                    &parsed.sql,
                    &scoped_level,
                )?;
                let policy_sql = policy
                    .effective_sql
                    .clone()
                    .unwrap_or_else(|| parsed.sql.clone());
                let executed_sql =
                    with_audit_marker(&policy_sql, state.active_profile.as_deref(), "oracle_query");
                let policy_functions = state
                    .profile_classifier
                    .policy_function_prover(&state.catalog_cache);
                let classified = resolve_query_block_read_with_routines(
                    cx,
                    state.conn.as_ref(),
                    &state.catalog_cache,
                    &executed_sql,
                    false,
                    ReadProofPolicy {
                        fga_evidence: state.fga_evidence_policy,
                        require_security_feature_evidence: state.require_security_feature_evidence,
                        trusted_views: state.trusted_views.as_ref(),
                        policy_functions: policy_functions.as_deref(),
                    },
                    Some(Arc::clone(&engine_proof.oracle)),
                )
                .await
                .and_then(|read| {
                    policy_scope.ensure_read_seen(&policy_sql, &read)?;
                    policy_scope.ensure_routine_reads_seen(&engine_proof)?;
                    Ok(read)
                });
                let (
                    gate,
                    verdict_certificate,
                    fga_evidence,
                    hard_parse_relations,
                    relation_security,
                    view_proofs,
                ) = match classified {
                    Ok(read) => (
                        Ok(()),
                        Some(read.decision.verdict_certificate().clone()),
                        read.fga_evidence,
                        read.relations,
                        read.relation_security,
                        read.view_proofs,
                    ),
                    Err(error) => (
                        Err(error),
                        None,
                        FgaEvidence::Proven,
                        Vec::new(),
                        Vec::new(),
                        Vec::new(),
                    ),
                };
                ReadExecutionPlan {
                    engine_proof: Some(engine_proof),
                    args: parsed,
                    audit_tool: "oracle_query".to_owned(),
                    executed_sql,
                    gate,
                    verdict_certificate,
                    as_of,
                    rls_vpd_relations: Vec::new(),
                    hard_parse_relations,
                    policy: policy.attachment.clone(),
                    fga_evidence,
                    relation_security,
                    view_proofs,
                    hard_parse_observations: Vec::new(),
                }
            };
            request_budget.enforce(cx).map_err(DbError::into_envelope)?;

            if prepared.gate.is_ok() {
                let cost_limit = effective_query_cost_limit(
                    self.max_query_cost()?,
                    prepared.args.max_query_cost,
                );
                let cumulative_policy = self.cumulative_query_cost_budget()?;
                let budget_profile = state
                    .active_profile
                    .clone()
                    .unwrap_or_else(|| "standalone".to_owned());
                let budget_principal = context
                    .principal_key()
                    .unwrap_or(oraclemcp_core::STDIO_EXPORT_PRINCIPAL)
                    .to_owned();
                let configured_plan_table =
                    self.profile_drain.accepted_config().and_then(|config| {
                        state
                            .active_profile
                            .as_deref()
                            .and_then(|profile| config.profile(profile))
                            .and_then(|profile| profile.explain_plan_table.clone())
                    });
                let require_hard_parse_evidence = state.require_hard_parse_evidence;
                let require_query_cost_estimate = state.require_query_cost_estimate;
                let cost_metadata_session = if cost_limit.is_some() || cumulative_policy.is_some() {
                    self.open_query_cost_metadata_session(cx, &state, &request_budget)
                        .await?
                } else {
                    None
                };
                let DispatcherState {
                    conn,
                    read_only_backstop,
                    checkpoints,
                    ..
                } = &mut *state;
                let cost_audit_subject = audit_subject(context, &self.default_audit_subject);
                let metadata_quarantine = SyncMutex::new(None);
                let metadata_limits_result =
                    cost_metadata_session.as_deref().map(|metadata_conn| {
                        ConnectionLimitGuard::install(
                            cx,
                            metadata_conn,
                            None,
                            None,
                            request_budget.deadline(),
                            Some(request_budget.db_quota()),
                        )
                    });
                let metadata_limits = match metadata_limits_result {
                    Some(Ok(limits)) => Some(limits),
                    Some(Err(error)) => {
                        let close_result = if let Some(session) = cost_metadata_session.as_deref() {
                            close_query_cost_metadata_session_ref(cx, session).await
                        } else {
                            Ok(())
                        };
                        if let Err(close_error) = close_result {
                            return Err(DbError::into_envelope(close_error));
                        }
                        return Err(DbError::into_envelope(error));
                    }
                    None => None,
                };
                let cost_conn = cost_metadata_session
                    .as_deref()
                    .unwrap_or_else(|| conn.as_ref());
                let gate_result = enforce_query_cost_gate(
                    QueryCostGateCtx {
                        cx,
                        conn: cost_conn,
                        auditor: self.auditor.as_deref(),
                        subject: &cost_audit_subject,
                        session: &scoped_level,
                        request_budget: &request_budget,
                        quarantine: if cost_metadata_session.is_some() {
                            &metadata_quarantine
                        } else {
                            &self.quarantine
                        },
                        require_hard_parse_evidence,
                        require_query_cost_estimate,
                    },
                    &prepared.args,
                    &prepared.executed_sql,
                    &prepared.hard_parse_relations,
                    configured_plan_table.as_deref(),
                    cost_limit,
                    CumulativeQueryCostGate {
                        profile: &budget_profile,
                        principal: &budget_principal,
                        policy: cumulative_policy.as_ref(),
                        store: self.query_cost_budget_store.as_deref(),
                    },
                )
                .await;
                let restore_error = metadata_limits.and_then(|limits| limits.restore().err());
                let close_result = if let Some(session) = cost_metadata_session.as_deref() {
                    close_query_cost_metadata_session_ref(cx, session).await
                } else {
                    Ok(())
                };
                if let Err(error) = close_result {
                    return Err(DbError::into_envelope(error));
                }
                if let Some(error) = restore_error {
                    return Err(DbError::into_envelope(error));
                }
                prepared.hard_parse_observations = gate_result?;
                if prepared.as_of.is_some() {
                    read_only_backstop.disarm();
                    // Arc I: the flashback wrapper rolls the session back, so
                    // Oracle erased every savepoint with it.
                    checkpoints.clear();
                } else {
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
            }

            let active_profile = state.active_profile.clone();
            let conn: &dyn OracleConnection = state.conn.as_ref();
            let policy_attachment = prepared.policy.clone();
            let fga_evidence = prepared.fga_evidence;
            let relation_security = prepared.relation_security.clone();
            let hard_parse_observations = prepared.hard_parse_observations.clone();
            let admitted = AdmittedRead::new(prepared, ReadQueryProvenance::CallerRead)?;
            append_view_proof_admission_audit(
                cx,
                conn,
                AuditEntryCtx {
                    auditor: self.auditor.as_deref(),
                    subject: &audit_subject(context, &self.default_audit_subject),
                    db_evidence: None,
                    impact: None,
                },
                "oracle_query",
                &admitted.plan.executed_sql,
                &admitted.plan.view_proofs,
            )
            .await?;
            if fga_evidence == FgaEvidence::Unavailable {
                append_fga_evidence_unavailable_audit(
                    AuditEntryCtx {
                        auditor: self.auditor.as_deref(),
                        subject: &audit_subject(context, &self.default_audit_subject),
                        db_evidence: None,
                        impact: None,
                    },
                    "oracle_query",
                )?;
            }
            append_security_feature_evidence_unavailable_audit(
                AuditEntryCtx {
                    auditor: self.auditor.as_deref(),
                    subject: &audit_subject(context, &self.default_audit_subject),
                    db_evidence: None,
                    impact: None,
                },
                "oracle_query",
                &relation_security,
            )?;
            let delivery = self
                .prepare_query_stream_delivery(cx, conn, request_budget, active_profile, admitted)
                .await?;
            (
                delivery,
                policy_attachment,
                fga_evidence,
                relation_security,
                hard_parse_observations,
            )
        };
        let (delivery, policy_attachment, fga_evidence, relation_security, hard_parse_observations) =
            delivery;

        let mut response = match delivery {
            QueryStreamDelivery::Rows(plan) => self.drive_query_row_stream(cx, *plan, frames).await,
            QueryStreamDelivery::Chunked(response) => {
                OracleDispatcher::emit_chunked_stream_frames(cx, response, frames).await
            }
        }?;
        if let (Some(tightening), Value::Object(map)) = (policy_attachment, &mut response) {
            map.insert("policy".to_owned(), tightening);
        }
        attach_fga_evidence(&mut response, fga_evidence);
        attach_security_feature_evidence(&mut response, &relation_security);
        attach_hard_parse_evidence(&mut response, &hard_parse_observations);
        Ok(response)
    }

    /// Run an oracle_query whose args were parsed and whose SQL was marked +
    /// classified ONCE up front (see `ReadExecutionPlan`). Reuses the prepared
    /// `executed_sql` and `gate` instead of re-parsing/re-marking/re-classifying
    /// — behavior is identical to the prior inline arm, with one classify run.
    async fn run_prepared_query(
        &self,
        cx: &Cx,
        runtime: PreparedQueryRuntime<'_>,
        admitted: AdmittedRead,
    ) -> Result<Value, ErrorEnvelope> {
        let (prepared, provenance) = admitted.into_parts();
        let PreparedQueryRuntime {
            conn,
            catalog_cache,
            request_budget,
            active_profile,
            export_access,
            request_subject,
        } = runtime;
        let ReadExecutionPlan {
            engine_proof,
            args: a,
            audit_tool,
            executed_sql,
            gate,
            verdict_certificate,
            as_of,
            rls_vpd_relations,
            hard_parse_relations: _,
            policy: _,
            fga_evidence,
            relation_security,
            view_proofs,
            hard_parse_observations: _,
        } = prepared;
        let timeout_seconds = a.timeout_seconds;
        let exports = self.exports.clone();
        let body_budget = request_budget.clone();
        let read_conn = ReadUncertaintyConn {
            inner: conn,
            quarantine: Some(&self.quarantine),
            provenance,
        };
        // A9: narrow the handler context to the read-path capability row
        // (TIME + IO; no SPAWN / REMOTE / RANDOM). The pure handler work below —
        // gate, bind conversion, cursor decode, serialization — runs under this
        // narrowed row; only the locked DB round trip (`OracleConnection` is
        // object-safe and takes the full `&Cx`) is handed the full `cx`, the one
        // documented IO exception.
        let read_cx = narrow_to_read_path(cx);
        with_call_timeout(
            cx,
            conn,
            &self.quarantine,
            request_budget,
            timeout_seconds,
            CompletionPolicy::EnforceDeadlineAfterBody,
            || async {
                dispatch_checkpoint(&read_cx, "oraclemcp.dispatch.query.before")?;
                // The read-only gate was computed ONCE up front (classified ==
                // executed); reuse the same verdict here. `executed_sql` is the
                // marked text that gate was computed against.
                gate?;
                if let Some(proof) = &engine_proof {
                    proof.revalidate(cx, conn).await?;
                }
                let binds = a
                    .binds
                    .iter()
                    .map(json_to_bind)
                    .collect::<Result<Vec<_>, _>>()?;
                // E2: the page cursor is an opaque, tamper-evident token bound to
                // THIS statement + active profile, decoded to a raw offset here (a
                // forged/cross-statement cursor fails closed).
                let offset =
                    decode_query_cursor(a.cursor.as_deref(), &a.sql, active_profile.as_deref())?;
                if a.format == QueryFormat::Arrow && (a.export || a.streaming) {
                    return Err(invalid_args(
                        "format=arrow is an inline result format and is mutually exclusive with \
                         export and streaming",
                    )
                    .with_next_step(
                        "use format=json with export/streaming, or remove export/streaming for an Arrow page",
                    ));
                }
                // K10: streaming delivery. The classifier already proved this read
                // (`gate?` above); streaming only changes how the SAME rows are
                // DELIVERED — as an ordered, resumable `chunks` array driven by
                // successive cursor pages, byte-identical to a manual cursor resume.
                if a.streaming {
                    if a.export {
                        return Err(invalid_args(
                            "streaming and export are mutually exclusive: choose incremental \
                         chunks (streaming=true) OR a single export resource (export=true)",
                        )
                        .with_next_step("re-run with exactly one of streaming / export"));
                    }
                    if as_of.is_some() {
                        return Err(invalid_args(
                            "streaming and as_of are mutually exclusive: a flashback read is \
                         delivered as a single page — resume it with the returned cursor",
                        )
                        .with_next_step("drop streaming, or page the as_of read with cursor"));
                    }
                    let caps = query_caps_from_args(&a);
                    let result_masking = self.result_masking_policy()?;
                    if result_masking.is_some() {
                        return Err(invalid_args(
                            "streaming masked query results is temporarily unavailable because \
                             mask-decision certificates must be audit-bound before rows leave the \
                             server",
                        )
                        .with_next_step(
                            "retry without streaming=true so the masked page can carry an audit-bound certificate",
                        ));
                    }
                    let serialize_opts =
                        query_serialize_options_from_args_with_policy(&a, result_masking.as_ref());
                    return stream_query_response(
                        cx,
                        &read_conn,
                        &body_budget,
                        &executed_sql,
                        &a.sql,
                        &binds,
                        caps,
                        offset,
                        &serialize_opts,
                        active_profile.as_deref(),
                    )
                    .await;
                }
                // E3b: when the caller opts into export, materialize the bounded full
                // result as an oracle-export://{id} resource and return a
                // resource_link instead of inlining the rows.
                if a.export {
                    append_view_proof_admission_audit(
                        cx, &read_conn,
                        AuditEntryCtx { auditor: self.auditor.as_deref(), subject: &request_subject, db_evidence: None, impact: None },
                        &audit_tool, &executed_sql, &view_proofs,
                    ).await?;
                    let result_masking = self.result_masking_policy()?;
                    return export_query_to_resource(
                        cx,
                        &read_conn,
                        &executed_sql,
                        &a,
                        &binds,
                        offset,
                        active_profile.as_deref(),
                        &export_access,
                        exports.as_deref(),
                        as_of.as_ref(),
                        result_masking.as_ref(),
                        self.auditor.as_deref(),
                        &request_subject,
                    )
                    .await;
                }
                // K9: when a flashback target is set, run the SAME proven SQL inside
                // a bounded DBMS_FLASHBACK window (`read_query_as_of`); otherwise the
                // plain read path. Both take the identical proven `executed_sql`.
                let caps = query_caps_from_args(&a);
                let result_masking = self.result_masking_policy()?;
                let serialize_opts =
                    query_serialize_options_from_args_with_policy(&a, result_masking.as_ref());
                let auditor = self.auditor.as_deref();
                if result_masking.is_some() && auditor.is_none() {
                    return Err(ErrorEnvelope::new(
                        ErrorClass::RuntimeStateRequired,
                        "result masking is active but no audit sink is configured; refusing to return a \
                         masked result without hash-chain binding",
                    )
                    .with_next_step(
                        "configure audit logging, or disable result masking for this profile",
                    ));
                }

                let mut read_audit_evidence =
                    collect_read_audit_db_evidence(cx, auditor, &read_conn).await?;
                if !view_proofs.is_empty() {
                    read_audit_evidence.get_or_insert_with(DbEvidence::default).view_proofs = view_proofs.clone();
                }
                let read_audit = AuditEntryCtx {
                    auditor,
                    subject: &request_subject,
                    db_evidence: read_audit_evidence.as_ref(),
                    impact: None,
                };
                if fga_evidence == FgaEvidence::Unavailable {
                    append_fga_evidence_unavailable_audit(read_audit, &audit_tool)?;
                }
                append_security_feature_evidence_unavailable_audit(
                    read_audit,
                    &audit_tool,
                    &relation_security,
                )?;

                // Resolve every structured flashback target before execution,
                // regardless of whether audit is configured. Timestamp input
                // becomes the exact SCN Oracle selected, which the response
                // echoes as a replay handle; the guard still sees only the
                // unchanged base SQL. A missing DBMS_FLASHBACK grant here
                // still typed-refuses (K9's replay contract genuinely needs
                // the capability — there is no snapshot-less AS-OF read).
                let replay_target = match as_of.as_ref() {
                    Some(as_of) => Some(AsOf::Scn(
                        as_of
                            .resolve_to_scn(cx, &read_conn)
                            .await
                            .map_err(DbError::into_envelope)?,
                    )),
                    None => None,
                };
                // F-S1 (SEC-4: self-heal DOWN, never silently UP): an ordinary
                // (non-AS-OF) audited read only probes the SCN for audit
                // provenance, so a missing DBMS_FLASHBACK grant degrades this
                // read explicitly via `observed_scn_for_audit` (which audits
                // the degradation itself) rather than blocking every audited
                // profile that has not separately granted the capability.
                let observed_scn = match (auditor, replay_target.as_ref()) {
                    (Some(_), Some(AsOf::Scn(scn))) => Some(*scn),
                    (Some(_), Some(AsOf::Timestamp(_))) => unreachable!(
                        "audited timestamp flashback targets are resolved to SCNs before execution"
                    ),
                    (Some(_), None) => observed_scn_for_audit(cx, &read_conn, catalog_cache, read_audit)
                        .await
                        .map_err(DbError::into_envelope)?,
                    (None, _) => None,
                };
                // The certificate is built whenever an auditor is configured,
                // even when `observed_scn` degraded to `None` above: the read
                // stays durably audited, just without a captured snapshot
                // (`VerdictCertificate::with_observed_scn` already accepts
                // `Option<u64>`, so this needs no new API).
                let audit_certificate = auditor
                    .map(|_| {
                        verdict_certificate
                            .as_ref()
                            .expect("a successful prepared read gate always retains its certificate")
                            .clone()
                            .with_observed_scn(observed_scn)
                            .audit_certificate()
                    })
                    .transpose()
                    .map_err(|error| {
                        ErrorEnvelope::new(
                            ErrorClass::Internal,
                            format!("cannot persist registered verdict certificate: {error}"),
                        )
                    })?;
                if let Some(audit_certificate) = audit_certificate.as_ref() {
                    append_query_read_audit(
                        read_audit,
                        &audit_tool,
                        &executed_sql,
                        observed_scn,
                        audit_certificate,
                        AuditOutcome::Pending,
                        None,
                        None,
                    )?;
                }

                let count_conn = self.impact_count.map(|count| ImpactCountConn { inner: &read_conn, count });
                let page_conn: &dyn OracleConnection = match &count_conn {
                    Some(conn) => conn,
                    None => &read_conn,
                };
                let read = match replay_target.as_ref() {
                    Some(as_of) => {
                        read_query_as_of(
                            cx,
                            page_conn,
                            &executed_sql,
                            &binds,
                            caps,
                            offset,
                            &serialize_opts,
                            as_of,
                        )
                        .await
                    }
                    None => {
                        read_query(
                            cx,
                            page_conn,
                            &executed_sql,
                            &binds,
                            caps,
                            offset,
                            &serialize_opts,
                        )
                        .await
                    }
                };
                let mut response = match read {
                    Ok(response) => response,
                    Err(error) => {
                        let failure = error.clone().into_envelope();
                        if let Some(audit_certificate) = audit_certificate.as_ref() {
                            append_query_read_audit(
                                read_audit,
                                &audit_tool,
                                &executed_sql,
                                observed_scn,
                                audit_certificate,
                                AuditOutcome::Failed,
                                None,
                                Some(&failure),
                            )?;
                        }
                        let mut envelope = DbError::into_envelope(error.clone());
                        if error.is_uncertain_session_state() {
                            // This is the sole proof boundary for an automatic
                            // replay: the read executor admitted this exact SQL
                            // as a guarded read and ReadUncertaintyConn already
                            // quarantined the failed pinned wire.
                            envelope = envelope
                                .with_statement_outcome(StatementOutcome::ProtocolUnsynchronized);
                        }
                        return Err(envelope);
                    }
                };
                if !rls_vpd_relations.is_empty() {
                    response.rls_vpd = Some(
                        observe_vpd_rls_for_relations_with_cached_bounded_probe(
                            cx,
                            &read_conn,
                            &rls_vpd_relations,
                            catalog_cache,
                        )
                        .await,
                    );
                }
                if let Some(audit_certificate) = audit_certificate.as_ref() {
                    append_query_read_audit(
                        read_audit,
                        &audit_tool,
                        &executed_sql,
                        observed_scn,
                        audit_certificate,
                        AuditOutcome::Succeeded,
                        Some(&mut response),
                        None,
                    )?;
                }
                let response = match a.format {
                    QueryFormat::Json => serde_json::to_value(response).unwrap_or(Value::Null),
                    QueryFormat::Arrow => query_response_as_arrow(response)?,
                };
                let mut response = reseal_query_cursor(response, &a.sql, active_profile.as_deref());
                attach_fga_evidence(&mut response, fga_evidence);
                attach_security_feature_evidence(&mut response, &relation_security);
                Ok(response)
            },
        )
        .await
    }
}

pub(super) async fn ensure_read_only_backstop_bounded(
    cx: &Cx,
    conn: &dyn OracleConnection,
    backstop: &mut ReadOnlyBackstop,
    checkpoints: &CheckpointWorkspace,
    level: &SessionLevelState,
    request_budget: &RequestBudget,
    quarantine: &SyncMutex<Option<ConnectionQuarantine>>,
) -> Result<(), ErrorEnvelope> {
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
    let result = backstop.ensure_armed(cx, conn, level).await;
    // Arc I: re-arming rolled the transaction back, so Oracle erased every
    // savepoint and every held statement with it. Drop the workspace belief
    // before anything can read it back as still-live.
    if matches!(result, Ok(true)) {
        checkpoints.clear();
    }
    let budget_after = request_budget.enforce(cx).map_err(DbError::into_envelope);
    let restore_error = limits.restore().err();
    if let Err(primary) = result {
        if let Some(restore_err) = restore_error {
            let _ = mark_connection_quarantined(
                quarantine,
                AuditOutcome::UnknownDiscarded,
                format!(
                    "read-only transaction backstop failed and request-limit restoration also failed: {restore_err}"
                ),
            );
        }
        return Err(primary);
    }
    if let Some(restore_err) = restore_error {
        return Err(limit_restore_failure(quarantine, false, restore_err));
    }
    budget_after
}

/// K10: deliver a proven read as an ordered, resumable `chunks` array —
/// streaming delivery of `oracle_query`. Each chunk is one [`read_query`]
/// cursor page, so a chunk's rows are BYTE-IDENTICAL to the page a caller
/// would get by resuming with the previous chunk's `next_cursor`; streaming
/// changes DELIVERY, never the proven-read bytes, and the classifier is
/// untouched (the read was already gated in `run_prepared_query`).
///
/// Backpressure / budget: every chunk boundary re-checkpoints `cx`, so the
/// request deadline + cancellation (the asupersync budget carried on `cx`)
/// stop the walk between pages — a cancelled or expired stream never keeps
/// fetching. Bounded by [`MAX_QUERY_STREAM_ROWS`]: at the cap the final chunk
/// carries a resume cursor and the response is flagged `truncated`.
///
/// Over the HTTP/SSE transport the assembled `chunks` are re-emitted as
/// individual `event: chunk` SSE frames by the transport layer
/// (`oraclemcp_core::http`); over stdio/JSON the same `chunks` array is the
/// inline incremental-delivery contract.
#[allow(clippy::too_many_arguments)]
pub(super) async fn stream_query_response(
    cx: &Cx,
    conn: &dyn OracleConnection,
    request_budget: &RequestBudget,
    executed_sql: &str,
    cursor_sql: &str,
    binds: &[OracleBind],
    caps: QueryCaps,
    start_offset: usize,
    serialize_opts: &SerializeOptions,
    active_profile: Option<&str>,
) -> Result<Value, ErrorEnvelope> {
    let page_rows = caps.max_rows.max(1);
    let max_chunks = MAX_QUERY_STREAM_ROWS.div_ceil(page_rows).max(1);
    let mut offset = start_offset;
    let mut chunks: Vec<Value> = Vec::new();
    let mut columns: Vec<String> = Vec::new();
    let mut total_rows = 0usize;
    let mut truncated = false;
    let mut final_cursor = Value::Null;
    for seq in 0..max_chunks {
        // Budget/cancellation checkpoint at every chunk boundary — the
        // backpressure signal for the walk (A9-narrowed cx is sufficient;
        // only the DB round trip inside read_query needs the full row).
        dispatch_checkpoint(cx, "oraclemcp.dispatch.query.stream.chunk")?;
        request_budget.enforce(cx).map_err(DbError::into_envelope)?;
        let page = read_query(cx, conn, executed_sql, binds, caps, offset, serialize_opts)
            .await
            .map_err(DbError::into_envelope)?;
        request_budget.enforce(cx).map_err(DbError::into_envelope)?;
        if seq == 0 {
            columns = page.columns.clone();
        }
        let more = page.truncated;
        let reached_cap = seq + 1 >= max_chunks;
        let last = !more || reached_cap;
        total_rows += page.row_count;
        // Re-seal the raw next offset as the tamper-evident cursor a
        // paginated caller would receive (E2); present only when more rows
        // remain. On the final chunk this doubles as the resume cursor.
        let sealed_next = page
            .next_cursor
            .as_deref()
            .map(|raw| Value::String(seal_raw_query_cursor(raw, cursor_sql, active_profile)))
            .unwrap_or(Value::Null);
        let next_offset = offset + page.row_count;
        chunks.push(json!({
            "seq": seq,
            "rows": page.rows,
            "row_count": page.row_count,
            "total_bytes": page.total_bytes,
            "next_cursor": sealed_next.clone(),
            "last": last,
        }));
        if last {
            truncated = more;
            final_cursor = sealed_next;
            break;
        }
        offset = next_offset;
    }
    let chunk_count = chunks.len();
    Ok(json!({
        "streaming": true,
        "columns": columns,
        "chunks": chunks,
        "chunk_count": chunk_count,
        "row_count": total_rows,
        "truncated": truncated,
        "next_cursor": final_cursor,
    }))
}

impl OracleDispatcher {
    /// Resolve the licensed diagnostic source, then run only its closed SQL ID.
    pub(super) async fn read_top_queries_catalog(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        metric: oraclemcp_db::TopSqlMetric,
        options: TopQueriesOptions,
    ) -> Result<Value, ErrorEnvelope> {
        let source = oraclemcp_db::resolve_top_sql_source_with_license(
            cx,
            conn,
            options.historical,
            options.diagnostics_pack_licensed,
        )
        .await
        .map_err(DbError::into_envelope)?;
        let (id, binds) = oraclemcp_db::top_sql_query_filtered(
            source,
            metric,
            options.top_n,
            options.min_pct,
            options.sql_id.as_deref(),
            options.sql_text.as_deref(),
        )
        .map_err(|error| *error)?;
        let rows = run_catalog_query(cx, conn, id, &binds)
            .await
            .map_err(DbError::into_envelope)?;
        Ok(json!({
            "source": serde_json::to_value(source).unwrap_or(Value::Null),
            "metric": serde_json::to_value(metric).unwrap_or(Value::Null),
            "rows": rows_to_json(&rows),
            "row_count": rows.len(),
        }))
    }

    pub(super) async fn prepare_query_stream_delivery(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        request_budget: RequestBudget,
        active_profile: Option<String>,
        admitted: AdmittedRead,
    ) -> Result<QueryStreamDelivery, ErrorEnvelope> {
        let (prepared, provenance) = admitted.into_parts();
        let ReadExecutionPlan {
            engine_proof,
            args: a,
            audit_tool: _,
            executed_sql,
            gate,
            verdict_certificate: _,
            as_of,
            rls_vpd_relations: _,
            hard_parse_relations: _,
            policy: _,
            fga_evidence: _,
            relation_security: _,
            view_proofs: _,
            hard_parse_observations: _,
        } = prepared;
        dispatch_checkpoint(cx, "oraclemcp.dispatch.query.row_stream.before")?;
        gate?;
        if let Some(proof) = &engine_proof {
            proof.revalidate(cx, conn).await?;
        }
        let binds = a
            .binds
            .iter()
            .map(json_to_bind)
            .collect::<Result<Vec<_>, _>>()?;
        let offset = decode_query_cursor(a.cursor.as_deref(), &a.sql, active_profile.as_deref())?;
        if a.export {
            return Err(invalid_args(
                "streaming and export are mutually exclusive: choose incremental \
                 delivery (streaming=true) OR a single export resource (export=true)",
            )
            .with_next_step("re-run with exactly one of streaming / export"));
        }
        if as_of.is_some() {
            return Err(invalid_args(
                "streaming and as_of are mutually exclusive: a flashback read is \
                 delivered as a single page — resume it with the returned cursor",
            )
            .with_next_step("drop streaming, or page the as_of read with cursor"));
        }
        let caps = query_caps_from_args(&a);
        let result_masking = self.result_masking_policy()?;
        if result_masking.is_some() {
            return Err(invalid_args(
                "streaming masked query results is temporarily unavailable because \
                 mask-decision certificates must be audit-bound before rows leave the server",
            )
            .with_next_step(
                "retry without streaming=true so the masked page can carry an audit-bound certificate",
            ));
        }
        let serialize_opts =
            query_serialize_options_from_args_with_policy(&a, result_masking.as_ref());
        let timeout = call_timeout_duration(a.timeout_seconds)?;
        let stream_budget = match timeout {
            Some(timeout) => request_budget.tighten_timeout(timeout),
            None => request_budget,
        };
        stream_budget.enforce(cx).map_err(DbError::into_envelope)?;
        let limits = ConnectionLimitGuard::install(
            cx,
            conn,
            Some(&self.quarantine),
            timeout,
            stream_budget.deadline(),
            Some(stream_budget.db_quota()),
        )
        .map_err(DbError::into_envelope)?;
        let fetch_rows = MAX_QUERY_STREAM_ROWS.saturating_add(1);
        let wrapped_sql = paginated_sql(&executed_sql, offset, fetch_rows);
        let stream_start = conn
            .query_row_stream_with_provenance(
                cx,
                &wrapped_sql,
                &binds,
                caps.max_rows.max(1),
                &serialize_opts,
                provenance,
            )
            .await
            .map_err(|err| self.stream_db_error_envelope(err));
        let restore = limits.restore();
        let stream_start = match (stream_start, restore) {
            (Ok(value), Ok(())) => value,
            (Err(err), _) => return Err(err),
            (Ok(QueryRowStreamStart::Stream(stream)), Err(err)) => {
                recover_row_stream_cleanup(cx, stream)
                    .await
                    .map_err(|recover_err| self.stream_db_error_envelope(recover_err))?;
                return Err(limit_restore_failure(&self.quarantine, false, err));
            }
            (Ok(_), Err(err)) => {
                return Err(limit_restore_failure(&self.quarantine, false, err));
            }
        };
        match stream_start {
            QueryRowStreamStart::Stream(stream) => {
                let columns = stream.columns().to_vec();
                Ok(QueryStreamDelivery::Rows(Box::new(QueryRowStreamPlan {
                    stream,
                    columns,
                    cursor_sql: a.sql,
                    active_profile,
                    start_offset: offset,
                    serialize_opts,
                    request_budget: stream_budget,
                })))
            }
            QueryRowStreamStart::Fallback { reason } => {
                tracing::debug!(
                    fallback_reason = %reason,
                    "oracle_query row streaming fell back to cursor chunks"
                );
                // `query_row_stream` returned after the first guard was
                // restored. Reinstall the exact same absolute deadline and
                // shared quota for the entire multi-page fallback; otherwise
                // every page would receive a fresh relative timeout.
                let fallback_limits = ConnectionLimitGuard::install(
                    cx,
                    conn,
                    Some(&self.quarantine),
                    timeout,
                    stream_budget.deadline(),
                    Some(stream_budget.db_quota()),
                )
                .map_err(DbError::into_envelope)?;
                let response = read_executor::stream_query_response(
                    cx,
                    conn,
                    &stream_budget,
                    &executed_sql,
                    &a.sql,
                    &binds,
                    caps,
                    offset,
                    &serialize_opts,
                    active_profile.as_deref(),
                )
                .await;
                let restore_error = fallback_limits.restore().err();
                let response = match response {
                    Ok(response) => response,
                    Err(primary) => {
                        if let Some(restore_error) = restore_error {
                            let _ = mark_connection_quarantined(
                                &self.quarantine,
                                AuditOutcome::UnknownDiscarded,
                                format!(
                                    "chunked stream fallback failed and request-limit restoration also failed: {restore_error}"
                                ),
                            );
                        }
                        return Err(primary);
                    }
                };
                if let Some(restore_error) = restore_error {
                    return Err(limit_restore_failure(
                        &self.quarantine,
                        false,
                        restore_error,
                    ));
                }
                Ok(QueryStreamDelivery::Chunked(response))
            }
        }
    }

    /// Admit once, then fetch both SCNs through the guarded pinned read lane.
    pub(super) async fn read_diff_time_pair(
        &self,
        cx: &Cx,
        request: TimeDiffReadRequest<'_>,
    ) -> Result<TimeDiffRead, ErrorEnvelope> {
        let TimeDiffReadRequest {
            conn,
            observed_conn,
            metadata_conn,
            catalog_cache,
            sql,
            active_profile,
            binds,
            caps,
            args,
            explicit_key,
            scn_a,
            scn_b,
            subject,
            fga_evidence_policy,
            require_security_feature_evidence,
            trusted_views,
            policy_scope,
            session,
        } = request;
        let policy_sql = govern_read_sql(&policy_scope, sql, session)?;
        let executed_sql = with_audit_marker(&policy_sql, active_profile, "oracle_diff");
        let admitted = resolve_read_only_relations_with_security_policy(
            cx,
            observed_conn,
            catalog_cache,
            &executed_sql,
            fga_evidence_policy,
            require_security_feature_evidence,
            trusted_views,
        )
        .await?;
        policy_scope.ensure_read_seen(&policy_sql, &admitted)?;
        let relations = admitted.relations;
        append_view_proof_admission_audit(
            cx,
            observed_conn,
            AuditEntryCtx {
                auditor: self.auditor.as_deref(),
                subject,
                db_evidence: None,
                impact: None,
            },
            "oracle_diff",
            &executed_sql,
            &admitted.view_proofs,
        )
        .await?;
        if admitted.fga_evidence == FgaEvidence::Unavailable {
            append_fga_evidence_unavailable_audit(
                AuditEntryCtx {
                    auditor: self.auditor.as_deref(),
                    subject,
                    db_evidence: None,
                    impact: None,
                },
                "oracle_diff",
            )?;
        }
        append_security_feature_evidence_unavailable_audit(
            AuditEntryCtx {
                auditor: self.auditor.as_deref(),
                subject,
                db_evidence: None,
                impact: None,
            },
            "oracle_diff",
            &admitted.relation_security,
        )?;
        let key_columns = if explicit_key.is_empty() {
            inferred_diff_key_columns(cx, metadata_conn, &relations).await?
        } else {
            explicit_key
        };
        let result_masking = self.result_masking_policy()?;
        let serialize_opts =
            diff_serialize_options_from_args_with_policy(args, result_masking.as_ref());
        let read_conn = ReadUncertaintyConn {
            inner: conn,
            quarantine: Some(&self.quarantine),
            provenance: ReadQueryProvenance::CallerRead,
        };
        let mut before = read_query_as_of(
            cx,
            &read_conn,
            &executed_sql,
            binds,
            caps,
            0,
            &serialize_opts,
            &AsOf::Scn(scn_a),
        )
        .await
        .map_err(DbError::into_envelope)?;
        let mut after = read_query_as_of(
            cx,
            &read_conn,
            &executed_sql,
            binds,
            caps,
            0,
            &serialize_opts,
            &AsOf::Scn(scn_b),
        )
        .await
        .map_err(DbError::into_envelope)?;
        bind_result_masking_audit(
            cx,
            &read_conn,
            self.auditor.as_deref(),
            subject,
            "oracle_diff",
            &executed_sql,
            &mut before,
        )
        .await?;
        bind_result_masking_audit(
            cx,
            &read_conn,
            self.auditor.as_deref(),
            subject,
            "oracle_diff",
            &executed_sql,
            &mut after,
        )
        .await?;
        Ok(TimeDiffRead {
            before,
            after,
            key_columns,
            fga_evidence: admitted.fga_evidence,
            relation_security: admitted.relation_security,
        })
    }

    /// Read one side of a cross-database `oracle_diff` from a named profile, on
    /// a connection opened and closed inside this call.
    ///
    /// Arc H adds *reach*, never admission surface. Every guard the caller would
    /// meet on the way to this database through `oracle_switch_profile` is met
    /// here, in the same order:
    ///
    /// 1. **Exposure (E5).** The profile is admitted through
    ///    [`ProfileDrainState::admit_mcp_profile`] before its credentials are
    ///    resolved, so a diff can never reach a profile the caller could not
    ///    switch to, and a hidden name is refused without revealing that it
    ///    exists.
    /// 2. **Its own catalog.** The statement is re-resolved and re-classified
    ///    against *this* database with a fresh
    ///    [`OracleCatalogResolverCache`]. The cache key carries no database
    ///    identity, so reusing the pinned session's cache would resolve this
    ///    database's SQL against the other one's objects — the same text can name
    ///    different objects here.
    /// 3. **Its own egress policy.** Rows are masked under this profile's
    ///    masking policy, not the active session's.
    ///
    /// The connection is transient: it is never installed in `DispatcherState`,
    /// so the pinned session, its transaction, and its quarantine are untouched.
    /// It is deliberately *not* wired to `self.quarantine` — a failure on the
    /// database being compared against must not poison the caller's own session.
    pub(super) async fn read_diff_side_from_profile(
        &self,
        cx: &Cx,
        request: DiffSideRequest<'_>,
    ) -> Result<DiffSideRead, ErrorEnvelope> {
        let DiffSideRequest {
            side,
            profile,
            sql,
            binds,
            caps,
            scn,
            serialize_defaults,
            subject,
            budget,
            infer_key,
            principal,
        } = request;

        let lease = match self
            .profile_drain
            .admit_mcp_profile(profile, self.mcp_exposure.is_exposed(profile))
        {
            ProfileGenerationAdmission::Ready(lease) => lease,
            ProfileGenerationAdmission::NotExposed => {
                return Err(diff_side_failure(
                    side,
                    profile,
                    profile_not_available(profile),
                ));
            }
            ProfileGenerationAdmission::Draining => {
                return Err(diff_side_failure(
                    side,
                    profile,
                    profile_draining_error(profile),
                ));
            }
        };
        let Some(connector) = &self.connector else {
            return Err(diff_side_failure(
                side,
                profile,
                ErrorEnvelope::new(
                    ErrorClass::RuntimeStateRequired,
                    "cross-database diff is unavailable in this server instance",
                )
                .with_next_step("restart the server with `oraclemcp serve --profile <name>`"),
            ));
        };
        let policy = profile_dispatch_policy(&lease)
            .map_err(|error| diff_side_failure(side, profile, error))?;
        let (conn, _stateless) = connector(cx, &lease)
            .await
            .map_err(|error| diff_side_failure(side, profile, DbError::into_envelope(error)))?
            .into_parts();

        let limits = ConnectionLimitGuard::install(
            cx,
            conn.as_ref(),
            None,
            None,
            budget.deadline(),
            Some(budget.db_quota()),
        )
        .map_err(|error| diff_side_failure(side, profile, DbError::into_envelope(error)))?;

        // Everything fallible below runs inside this block so the connection's
        // request limits are always restored, whatever the outcome.
        let read = async {
            let observed = ReadUncertaintyConn {
                inner: conn.as_ref(),
                quarantine: None,
                provenance: ReadQueryProvenance::CallerRead,
            };
            // The side's own profile decides its SQL policy too.
            let current_schema = match policy.sql_policy {
                Some(_) => describe_conn(cx, &observed)
                    .await
                    .ok()
                    .and_then(|info| info.current_schema)
                    .map(|schema| schema.to_ascii_uppercase()),
                None => None,
            };
            let policy_scope = PolicyScope {
                policy: policy.sql_policy.as_ref(),
                current_schema: current_schema.as_deref(),
                principal,
            };
            let policy_sql = govern_read_sql(&policy_scope, sql, &policy.level)?;
            let executed_sql = with_audit_marker(&policy_sql, Some(profile), "oracle_diff");
            let catalog_cache = OracleCatalogResolverCache::new();
            // The side's own profile decides its FGA evidence rule.
            let admitted = resolve_read_only_relations_with_security_policy(
                cx,
                &observed,
                &catalog_cache,
                &executed_sql,
                policy.fga_evidence_policy,
                policy.require_security_feature_evidence,
                policy.trusted_views.as_ref(),
            )
            .await?;
            policy_scope.ensure_read_seen(&policy_sql, &admitted)?;
            let relations = admitted.relations;
            append_view_proof_admission_audit(
                cx,
                &observed,
                AuditEntryCtx {
                    auditor: self.auditor.as_deref(),
                    subject,
                    db_evidence: None,
                    impact: None,
                },
                "oracle_diff",
                &executed_sql,
                &admitted.view_proofs,
            )
            .await?;
            if admitted.fga_evidence == FgaEvidence::Unavailable {
                append_fga_evidence_unavailable_audit(
                    AuditEntryCtx {
                        auditor: self.auditor.as_deref(),
                        subject,
                        db_evidence: None,
                        impact: None,
                    },
                    "oracle_diff",
                )?;
            }
            append_security_feature_evidence_unavailable_audit(
                AuditEntryCtx {
                    auditor: self.auditor.as_deref(),
                    subject,
                    db_evidence: None,
                    impact: None,
                },
                "oracle_diff",
                &admitted.relation_security,
            )?;
            let inferred_key = if infer_key {
                inferred_diff_key_columns(cx, &observed, &relations).await?
            } else {
                Vec::new()
            };
            let serialize_opts = SerializeOptions {
                result_masking: policy.result_masking.clone(),
                ..serialize_defaults
            };
            let mut response = match scn {
                Some(scn) => {
                    read_query_as_of(
                        cx,
                        &observed,
                        &executed_sql,
                        binds,
                        caps,
                        0,
                        &serialize_opts,
                        &AsOf::Scn(scn),
                    )
                    .await
                }
                None => {
                    read_query(
                        cx,
                        &observed,
                        &executed_sql,
                        binds,
                        caps,
                        0,
                        &serialize_opts,
                    )
                    .await
                }
            }
            .map_err(DbError::into_envelope)?;
            bind_result_masking_audit(
                cx,
                &observed,
                self.auditor.as_deref(),
                subject,
                "oracle_diff",
                &executed_sql,
                &mut response,
            )
            .await?;
            Ok(DiffSideRead {
                response,
                inferred_key,
                fga_evidence: admitted.fga_evidence,
                relation_security: admitted.relation_security,
            })
        }
        .await
        .map_err(|error| diff_side_failure(side, profile, error));

        // Restore before surfacing the read outcome: a restore failure on a
        // connection we are about to drop must not mask the real error.
        let restore = limits
            .restore()
            .map_err(|error| diff_side_failure(side, profile, DbError::into_envelope(error)));
        let read = read?;
        restore?;
        Ok(read)
    }
}

pub(super) struct TopQueriesOptions {
    pub(super) top_n: u32,
    pub(super) min_pct: Option<u8>,
    pub(super) sql_id: Option<String>,
    pub(super) sql_text: Option<String>,
    pub(super) historical: bool,
    pub(super) diagnostics_pack_licensed: bool,
}

#[cfg(test)]
mod impact_count_tests {
    use super::*;

    struct CountRows;

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for CountRows {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }
        async fn close(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn ping(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn describe(&self, _: &Cx) -> Result<OracleConnectionInfo, DbError> {
            unreachable!()
        }
        async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
            unreachable!()
        }
        async fn commit(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn query_rows(
            &self,
            _: &Cx,
            _: &str,
            _: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            panic!("count read lost its typed provenance")
        }
        async fn query_rows_with_provenance(
            &self,
            _: &Cx,
            sql: &str,
            binds: &[OracleBind],
            provenance: ReadQueryProvenance,
            options: Option<&SerializeOptions>,
        ) -> Result<Vec<OracleRow>, DbError> {
            use oraclemcp_db::CatalogQueryId::{CurrentScn, SessionContext};

            let (id, column, value) = if sql == CurrentScn.spec().sql {
                assert!(options.is_none());
                (CurrentScn, "OBSERVED_SCN", "123")
            } else {
                assert_eq!(options.unwrap().max_lob_chars, 73);
                (SessionContext, "COUNT(*)", "17")
            };
            assert_eq!(sql, id.spec().sql);
            assert_eq!(provenance, ReadQueryProvenance::Catalog(id));
            assert!(binds.is_empty());
            Ok(vec![OracleRow {
                columns: vec![(
                    column.into(),
                    oraclemcp_db::OracleCell::new("NUMBER", Some(value.into())),
                )],
            }])
        }
    }

    #[test]
    fn impact_count_keeps_the_explicit_catalog_origin_and_captures_the_count() {
        let id = oraclemcp_db::CatalogQueryId::SessionContext;
        let inner = ReadUncertaintyConn {
            inner: &CountRows,
            quarantine: None,
            provenance: ReadQueryProvenance::ServerRead,
        };
        let count = std::sync::OnceLock::new();
        let connection = ImpactCountConn {
            inner: &inner,
            count: &count,
        };
        let options = SerializeOptions {
            max_lob_chars: 73,
            ..Default::default()
        };
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        let rows = runtime.block_on(async {
            let cx = Cx::current().unwrap();
            let scn = oraclemcp_db::run_catalog_query(
                &cx,
                &connection,
                oraclemcp_db::CatalogQueryId::CurrentScn,
                &[],
            )
            .await
            .unwrap();
            assert_eq!(scn[0].text("OBSERVED_SCN"), Some("123"));
            assert!(count.get().is_none());
            connection
                .query_rows_with_provenance(
                    &cx,
                    id.spec().sql,
                    &[],
                    ReadQueryProvenance::Catalog(id),
                    Some(&options),
                )
                .await
                .unwrap()
        });
        assert_eq!(count.get(), Some(&17));
        assert_eq!(rows[0].columns[0].1.text(), Some("17"));
    }
}

#[cfg(test)]
mod fga_shape_tests {
    use super::*;

    #[test]
    fn fga_evidence_unknown_refusal_points_to_doctor_and_the_grant() {
        let unknown = fga_refusal("fga_evidence_unknown");
        // Still the same fail-closed refusal (.6.9); only the hint is new.
        assert_eq!(unknown.error_class, ErrorClass::ForbiddenStatement);
        assert!(unknown.message.ends_with("fga_evidence_unknown"));
        let hint = unknown.next_steps.join(" ");
        assert!(hint.contains("fga_catalog_unreadable"), "{hint}");
        assert!(hint.contains("oraclemcp doctor --online"), "{hint}");
        assert!(hint.contains("require_fga_evidence = true"), "{hint}");
        assert!(hint.contains("GRANT SELECT ANY DICTIONARY"), "{hint}");
        assert!(hint.contains("docs/operations.md §3.1"), "{hint}");

        let handler = fga_refusal("fga_handler_autonomous");
        assert_eq!(handler.error_class, ErrorClass::ForbiddenStatement);
        let hint = handler.next_steps.join(" ");
        assert!(hint.contains("remove the FGA handler"), "{hint}");
        assert!(!hint.contains("SELECT ANY DICTIONARY"), "{hint}");
    }

    #[test]
    fn generated_sample_shape_is_eligible_for_semantic_read_proof() {
        let sql = "SELECT * FROM APP.ORDERS WHERE ROWNUM <= :1";
        let preliminary = READ_PRECHECK_CLASSIFIER.classify(sql);
        ensure_read_only_decision(preliminary).expect("sample shape must pass read precheck");
        semantic_read_plan_checked(sql).expect("sample shape must have a semantic read plan");
    }

    #[test]
    fn generated_lob_shape_is_eligible_for_semantic_read_proof() {
        let sql = oraclemcp_db::read_lob_sql("APP", "ORDERS", "NOTE", "ID")
            .expect("fixed identifiers form a read query");
        let preliminary = READ_PRECHECK_CLASSIFIER.classify(&sql);
        ensure_read_only_decision(preliminary).expect("LOB shape must pass read precheck");
        semantic_read_plan_checked(&sql).expect("LOB shape must have a semantic read plan");
    }
}

#[cfg(test)]
mod read_shape_binding_tests {
    use super::*;

    /// A read sqlparser 0.63 cannot parse (flashback `AS OF`).
    const FLASHBACK: &str = "SELECT ID FROM APP.ORDERS AS OF SCN 12345";

    #[test]
    fn read_path_binds_the_shape_fallback_only_with_the_engine() {
        let level = with_read_shape(Classifier::engine_free_baseline(ClassifierConfig::new()))
            .classify(FLASHBACK)
            .required_level;
        let planned =
            semantic_read_plan_checked_with_shape(FLASHBACK, read_shape_oracle().as_deref())
                .is_ok();
        if cfg!(feature = "plsql-intelligence") {
            assert!(read_shape_oracle().is_some());
            assert_eq!(level, Some(oraclemcp_guard::OperatingLevel::ReadOnly));
            assert!(planned);
        } else {
            // Engine-free builds keep today's refusal of every parse failure.
            assert!(read_shape_oracle().is_none());
            assert_eq!(level, Some(oraclemcp_guard::OperatingLevel::ReadWrite));
            assert!(!planned);
        }
    }

    /// Only the engine reads these, and Oracle 23ai runs a function of that name.
    #[cfg(feature = "plsql-intelligence")]
    #[test]
    fn the_shape_fallback_names_the_calls_that_only_look_built_in() {
        for (sql, word) in [
            ("SELECT ID + SOME(ID) FROM APP.ORDERS", "SOME"),
            ("SELECT NEW(ID IN ID) FROM APP.ORDERS", "NEW"),
            (
                "SELECT - CONNECT_BY_ROOT(ID IN ID) FROM APP.ORDERS",
                "CONNECT_BY_ROOT",
            ),
            (
                "SELECT MAX(ID) KEEP (DENSE_RANK LAST ORDER BY MAXVALUE) FROM APP.ORDERS",
                "MAXVALUE",
            ),
            (
                "SELECT MAX(ID) KEEP (DENSE_RANK LAST ORDER BY MINVALUE) FROM APP.ORDERS",
                "MINVALUE",
            ),
        ] {
            let plan = semantic_read_plan_checked_with_shape(sql, read_shape_oracle().as_deref());
            let calls = plan.expect(sql).shadowed_calls;
            assert_eq!(calls.len(), 1, "{sql}: {calls:?}");
            assert_eq!(calls[0].parts, [word]);
        }
    }
}
