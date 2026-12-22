//! Settle an edition operation whose result the server never learned.
//!
//! Such an operation blocks every later one on its database. Nothing here
//! sends DDL: Oracle's catalog shows what the earlier statement did, and
//! either its effect or the end of its session shows that it is over. What it
//! left in the child edition is then the starting point of the next operation.

use super::*;
use oraclemcp_core::{
    change_proposal::EditionProposalView,
    edition_journal::{
        EditionOperationRecord, OperationState, ReconcileVerdict, ReconciliationReason,
    },
};
use oraclemcp_db::edition_session_has_ended;

pub(super) fn blocked(reason: &str) -> ErrorEnvelope {
    unavailable(format!(
        "an earlier change-request operation on this database is unsettled: {reason}"
    ))
    .with_next_step(
        "once its Oracle session has ended, repeat this request on the profile that confirmed the earlier one; \
         that closes it, never repeats its DDL, and shows what the child edition contains now",
    )
    .with_next_step(
        "the end of that session is read from SYS.GV_$SESSION, where its instance has to answer; without that privilege, or if the session does not end by itself, ask the database administrator",
    )
}

/// The journal marks an operation as executing only while this server runs it.
pub(super) fn require_idle(record: &EditionOperationRecord) -> Result<(), ErrorEnvelope> {
    if matches!(
        record.state,
        OperationState::Executing | OperationState::Reconciling
    ) {
        return Err(blocked("it is still running on another lane"));
    }
    Ok(())
}

/// Read this before the catalog: a statement that ends in between would
/// otherwise leave an effect that nobody looks at.
pub(super) async fn call_has_ended(
    cx: &Cx,
    conn: &dyn OracleConnection,
    record: &EditionOperationRecord,
) -> Result<bool, ErrorEnvelope> {
    let Some(session) = &record.intent.session else {
        return Ok(false);
    };
    match edition_session_has_ended(cx, conn, session).await {
        Ok(ended) => Ok(ended),
        Err(error) if error.is_uncertain_session_state() => Err(catalog_error(error)),
        Err(error) => {
            tracing::info!(%error, "the session of an earlier edition operation is not observable");
            Ok(false)
        }
    }
}

/// Release an operation that never reached Oracle. No catalog read can tell
/// more about it, so an unreadable catalog must not keep it open.
pub(super) fn release_unsent(
    audit: AuditCtx<'_>,
    journal: &EditionOperationJournal,
    record: &EditionOperationRecord,
) -> Result<bool, ErrorEnvelope> {
    struct Unsent;
    impl EditionStateProbe for Unsent {
        fn observe(
            &self,
            _: &EditionOperationIntent,
        ) -> Result<EditionStateObservation, EditionJournalError> {
            Err(EditionJournalError::Invalid(
                "the operation may have been sent".into(),
            ))
        }
    }
    if record.dispatch_may_have_started {
        return Ok(false);
    }
    settle(audit, None, journal, record, "it was never sent", &Unsent)?;
    Ok(true)
}

/// Oracle runs one call of a session at a time. When the session answers
/// again, the failed call is over, and an unchanged catalog shows that it left
/// nothing behind. Without both, the outcome stays unknown.
pub(super) async fn settle_error(
    cx: &Cx,
    conn: &dyn OracleConnection,
    quarantine: &SyncMutex<Option<ConnectionQuarantine>>,
    error: ErrorEnvelope,
    session: Option<&EditionSession>,
    unchanged: impl Future<Output = Result<bool, ErrorEnvelope>>,
) -> (ErrorEnvelope, StatementOutcome) {
    let outcome = error
        .statement_outcome
        .unwrap_or(StatementOutcome::DdlOutcomeUnknown);
    let (StatementOutcome::DdlOutcomeUnknown, Some(session), Some(start)) =
        (outcome, session, error.message.find("ORA-"))
    else {
        return (error, outcome);
    };
    let answers = read_edition_operation_session(cx, conn)
        .await
        .is_ok_and(|current| current.as_ref() == Some(session));
    if !answers || !unchanged.await.unwrap_or(false) {
        return (error, outcome);
    }
    // The statement runner gave the session up because it could not tell. Any
    // other reason to give it up still holds.
    match quarantine.lock() {
        Ok(mut quarantine) if quarantine.as_ref().is_none_or(|q| q.only_statement_effect) => {
            *quarantine = None;
        }
        _ => return (error, outcome),
    }
    let mut plain = DbError::Execute(error.message[start..].to_owned()).into_envelope();
    plain.message = format!(
        "Oracle refused the statement and nothing changed: {}",
        plain.message
    );
    (plain, StatementOutcome::RolledBack)
}

/// The record that closes an operation, and with it who may continue.
fn record_settlement(
    audit: AuditCtx<'_>,
    evidence: Option<&DbEvidence>,
    record: &EditionOperationRecord,
    what: &str,
    outcome: AuditOutcome,
) -> Result<(), ErrorEnvelope> {
    let intent = &record.intent;
    append_audit(
        AuditEntryCtx {
            auditor: audit.auditor,
            subject: audit.subject,
            db_evidence: evidence,
            impact: None,
        },
        "change_request_settlement",
        &format!(
            "settle {:?} {} of change request {}: {what}",
            intent.kind, intent.operation_id, intent.proposal_id
        ),
        "GUARDED",
        None,
        outcome,
    )
}

pub(super) fn settle(
    audit: AuditCtx<'_>,
    evidence: Option<&DbEvidence>,
    journal: &EditionOperationJournal,
    record: &EditionOperationRecord,
    what: &str,
    probe: &dyn EditionStateProbe,
) -> Result<ReconcileVerdict, ErrorEnvelope> {
    let note = |what: &str, outcome| record_settlement(audit, evidence, record, what, outcome);
    // The journal closes the operation for good, so the trail comes first.
    note(what, AuditOutcome::Pending)?;
    let verdict = journal
        .reconcile(&record.intent.operation_id, probe)
        .map_err(unavailable)?;
    if let ReconcileVerdict::OperatorReconciliationRequired { reason, .. } = &verdict {
        let reason = match reason {
            ReconciliationReason::PriorExecutionMayStillBeRunning => {
                "its Oracle session may still be running it"
            }
            ReconciliationReason::ObservedStateDiffers => {
                "the catalog shows neither its starting point nor its result"
            }
            ReconciliationReason::ObservationUnavailable => "the catalog could not be read",
        };
        note(
            &format!("{what}: it stays open, {reason}"),
            AuditOutcome::Failed,
        )?;
        return Err(blocked(&format!("{what}: {reason}")));
    }
    let result = match verdict {
        ReconcileVerdict::Applied => "its result is in the catalog",
        ReconcileVerdict::Ended => "it is over; the catalog shows something else than its result",
        _ => "it left nothing behind",
    };
    note(&format!("{what}: {result}"), AuditOutcome::Succeeded)?;
    Ok(verdict)
}

/// Settle what blocks a new open on the current database. An edition that an
/// earlier confirmed open did create becomes the change request it was meant
/// to be. A stage is settled here only when its edition has been dropped.
pub(super) async fn settle_opens(
    cx: &Cx,
    conn: &dyn OracleConnection,
    audit: AuditCtx<'_>,
    lane: &EditionConnectionState,
    profile: &ConnectionProfile,
    store: &ChangeProposalStore,
    journal: &EditionOperationJournal,
) -> Result<Vec<EditionProposalView>, ErrorEnvelope> {
    let database = DatabaseIdentity::from(lane);
    let mut created = Vec::new();
    for record in journal.unresolved().map_err(unavailable)? {
        let intent = &record.intent;
        let expected = &intent.expected_postcondition;
        if expected.database != database {
            continue;
        }
        require_idle(&record)?;
        if release_unsent(audit, journal, &record)? {
            continue;
        }
        let ended = call_has_ended(cx, conn, &record).await?;
        let (snapshot, _) = observe_branch(
            cx,
            conn,
            lane,
            &expected.parent_edition,
            &expected.child_edition,
        )
        .await?;
        if intent.kind != EditionOperationKind::Open && snapshot.child_exists {
            return Err(blocked(&format!(
                "it is a stage on change request {id}, and the next stage preview on {id} settles it",
                id = intent.proposal_id
            )));
        }
        let what = format!("edition \"{}\"", expected.child_edition);
        let evidence = collect_read_audit_db_evidence(cx, audit.auditor, conn).await?;
        if snapshot == *expected {
            // Record the request first: a stop between the two steps leaves the
            // operation unsettled, and the next attempt finds the record.
            let view = match store.edition_proposal(&intent.proposal_id) {
                Ok(proposal) => proposal.view(),
                Err(ChangeProposalError::UnknownEditionProposal) => {
                    if intent.profile != profile.name {
                        return Err(blocked("another profile confirmed it"));
                    }
                    // Nobody confirmed this step in the current request.
                    record_settlement(
                        audit,
                        evidence.as_ref(),
                        &record,
                        &format!("{what} becomes the change request it was opened for"),
                        AuditOutcome::Pending,
                    )?;
                    record_open(store, profile, intent, lane)?
                }
                Err(error) => return Err(store_error(error)),
            };
            created.push(view);
        }
        let probe = LifecycleProbe {
            lane: lane.clone(),
            // While the edition exists, a pending CREATE of it can only fail.
            prior_execution: if ended || snapshot.child_exists {
                PriorExecutionEvidence::ProvenQuiescent
            } else {
                PriorExecutionEvidence::MayStillBeExecuting
            },
            snapshot,
        };
        settle(audit, evidence.as_ref(), journal, &record, &what, &probe)?;
    }
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::super::tests::profile;
    use super::*;
    use oraclemcp_core::edition_journal::OperationState;
    use oraclemcp_db::{OracleBackend, OracleCell, OracleConnectionInfo};
    use std::sync::{Arc, Mutex};

    const RECORDED: &str = "4711";

    fn session() -> EditionSession {
        EditionSession {
            audit_id: RECORDED.into(),
            instance: "1".into(),
        }
    }

    /// A catalog with one parent, at most one child and two sessions. Any
    /// statement that is not one of its reads fails the test.
    struct Catalog {
        default: &'static str,
        child: bool,
        recorded_session: bool,
        /// `None` shows the sessions of the database.
        sessions_denied: Option<fn() -> DbError>,
    }

    impl Default for Catalog {
        fn default() -> Self {
            Self {
                default: "BASE",
                child: false,
                recorded_session: false,
                sessions_denied: None,
            }
        }
    }

    fn row(columns: &[(&str, Option<&str>)]) -> OracleRow {
        OracleRow {
            columns: columns
                .iter()
                .map(|(name, value)| {
                    let cell = OracleCell::new("VARCHAR2", value.map(str::to_owned));
                    ((*name).to_owned(), cell)
                })
                .collect(),
        }
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for Catalog {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }
        async fn query_rows(
            &self,
            _: &Cx,
            sql: &str,
            _: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            let is = |id: CatalogQueryId| sql == id.spec().sql;
            if is(CatalogQueryId::EditionConnectionState) {
                return Ok(vec![row(&[
                    ("DB_UNIQUE_NAME", Some("DB")),
                    ("DBID", Some("1")),
                    ("CON_UID", Some("2")),
                    ("CONTAINER_NAME", Some("PDB")),
                    ("CURRENT_SCHEMA", Some("APP")),
                    ("SERVICE_NAME", Some("pdb")),
                    ("DEFAULT_EDITION", Some(self.default)),
                    ("SERVICE_EDITION", None),
                    ("SESSION_EDITION", Some(self.default)),
                    ("CURRENT_EDITION", Some(self.default)),
                ])]);
            }
            if is(CatalogQueryId::EditionBranchState) {
                let edition = |name, parent| {
                    row(&[
                        ("EDITION_NAME", Some(name)),
                        ("PARENT_EDITION_NAME", parent),
                        ("USABLE", Some("YES")),
                    ])
                };
                let mut rows = vec![edition("BASE", None)];
                if self.child {
                    rows.push(edition("CHILD", Some("BASE")));
                }
                return Ok(rows);
            }
            if is(CatalogQueryId::EditionOperationSession) {
                if let Some(denied) = self.sessions_denied {
                    return Err(denied());
                }
                return Ok(vec![row(&[
                    ("AUDSID", Some(RECORDED)),
                    ("INSTANCE", Some("1")),
                ])]);
            }
            if is(CatalogQueryId::EditionSessionPresence) {
                if let Some(denied) = self.sessions_denied {
                    return Err(denied());
                }
                let recorded = if self.recorded_session { "Y" } else { "N" };
                return Ok(vec![row(&[
                    ("INSTANCE", Some("1")),
                    ("RECORDED", Some(recorded)),
                    ("OBSERVER", Some("Y")),
                    ("OWN_AUDSID", Some("900")),
                ])]);
            }
            panic!("unexpected read {sql}")
        }
        async fn execute(&self, _: &Cx, sql: &str, _: &[OracleBind]) -> Result<u64, DbError> {
            panic!("reconciliation sent {sql}")
        }
        async fn ping(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn describe(&self, _: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo::default())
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

    fn run<T>(test: impl Future<Output = T>) -> T {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(test)
    }

    /// Keeps what was recorded, or refuses to record anything.
    #[derive(Clone, Default)]
    struct Trail {
        records: Arc<Mutex<Vec<(AuditOutcome, String)>>>,
        broken: bool,
    }
    impl oraclemcp_audit::AuditSink for Trail {
        fn append(
            &self,
            record: &oraclemcp_audit::AuditRecord,
        ) -> Result<(), oraclemcp_audit::AuditError> {
            if self.broken {
                return Err(oraclemcp_audit::AuditError::Io("synthetic".into()));
            }
            self.records
                .lock()
                .unwrap()
                .push((record.outcome, record.sql_preview.clone()));
            Ok(())
        }
        fn flush(&self) -> Result<(), oraclemcp_audit::AuditError> {
            Ok(())
        }
    }
    impl Trail {
        fn auditor(&self) -> Auditor {
            let key = oraclemcp_audit::SigningKey::new("reconcile-test", vec![34; 32]).unwrap();
            Auditor::new(Box::new(self.clone()), key)
        }
        fn outcomes(&self) -> Vec<AuditOutcome> {
            self.records.lock().unwrap().iter().map(|r| r.0).collect()
        }
    }

    struct State {
        _root: tempfile::TempDir,
        store: ChangeProposalStore,
        journal: EditionOperationJournal,
    }

    /// A service state holding one operation that was sent and never answered.
    async fn unsettled(cx: &Cx, kind: EditionOperationKind) -> State {
        let (state, prepared) = prepared(cx, kind).await;
        state
            .journal
            .execute(prepared, || async {
                ((), StatementOutcome::DdlOutcomeUnknown)
            })
            .await
            .unwrap();
        state
    }

    /// The same one step earlier: recorded, but never sent.
    async fn prepared(
        cx: &Cx,
        kind: EditionOperationKind,
    ) -> (
        State,
        oraclemcp_core::edition_journal::PreparedEditionOperation,
    ) {
        let root = tempfile::tempdir().unwrap();
        let owner = oraclemcp_core::FileStore::open(root.path())
            .and_then(|store| store.acquire_service_owner("reconcile-test"))
            .unwrap();
        let store = ChangeProposalStore::open_with_owner(owner.clone()).unwrap();
        let journal = EditionOperationJournal::open_with_owner(owner).unwrap();
        let conn = Catalog::default();
        let lane = read_edition_connection_state(cx, &conn).await.unwrap();
        let (before, _) = observe_branch(cx, &conn, &lane, "BASE", "CHILD")
            .await
            .unwrap();
        let mut after = before.clone();
        after.child_exists = true;
        after.child_usable = true;
        after.child_parent = Some("BASE".into());
        if kind == EditionOperationKind::Stage {
            after
                .object_hashes
                .insert("object".into(), oraclemcp_audit::sha256_hex(b"source"));
        }
        let prepared = journal
            .prepare(EditionOperationIntent {
                operation_id: "operation-1".into(),
                kind,
                proposal_id: "edition-1".into(),
                proposal_revision: 0,
                precondition_digest: before.digest().unwrap(),
                expected_postcondition: after,
                started_at: 1,
                profile: "development".into(),
                session: Some(session()),
                staged_object: None,
            })
            .unwrap();
        let state = State {
            _root: root,
            store,
            journal,
        };
        (state, prepared)
    }

    impl State {
        async fn settle(
            &self,
            cx: &Cx,
            conn: &Catalog,
            profile: &ConnectionProfile,
        ) -> Result<Vec<String>, ErrorEnvelope> {
            self.settle_audited(cx, conn, profile, &Trail::default())
                .await
        }
        async fn settle_audited(
            &self,
            cx: &Cx,
            conn: &Catalog,
            profile: &ConnectionProfile,
            trail: &Trail,
        ) -> Result<Vec<String>, ErrorEnvelope> {
            let lane = read_edition_connection_state(cx, conn).await.unwrap();
            let auditor = trail.auditor();
            let audit = AuditCtx {
                auditor: Some(&auditor),
                subject: &AuditSubject::new("test", "reconcile"),
            };
            settle_opens(cx, conn, audit, &lane, profile, &self.store, &self.journal)
                .await
                .map(|created| created.into_iter().map(|r| r.proposal_id).collect())
        }
        fn state(&self) -> Option<OperationState> {
            self.journal.unresolved().unwrap().first().map(|r| r.state)
        }
    }

    fn development() -> ConnectionProfile {
        profile(true, false, OperatingLevel::Ddl)
    }

    #[test]
    fn an_edition_from_an_unanswered_open_becomes_its_change_request() {
        run(async {
            let cx = Cx::current().unwrap();
            let state = unsettled(&cx, EditionOperationKind::Open).await;
            // The edition itself proves the end, whatever the sessions show.
            let created = Catalog {
                child: true,
                recorded_session: true,
                ..Default::default()
            };
            let mut other = development();
            other.name = "other".into();
            let error = state.settle(&cx, &created, &other).await.unwrap_err();
            assert!(error.message.contains("another profile"), "{error:?}");
            assert_eq!(state.state(), Some(OperationState::OutcomeUnknown));
            assert!(state.store.edition_proposal("edition-1").is_err());

            let broken = Trail {
                broken: true,
                ..Default::default()
            };
            let unrecorded = state
                .settle_audited(&cx, &created, &development(), &broken)
                .await;
            assert!(unrecorded.is_err());
            assert_eq!(state.state(), Some(OperationState::OutcomeUnknown));
            assert!(state.store.edition_proposal("edition-1").is_err());

            let trail = Trail::default();
            let requests = state
                .settle_audited(&cx, &created, &development(), &trail)
                .await
                .unwrap();
            assert_eq!(requests, ["edition-1"]);
            assert_eq!(
                trail.outcomes(),
                [
                    AuditOutcome::Pending,
                    AuditOutcome::Pending,
                    AuditOutcome::Succeeded
                ]
            );
            assert_eq!(state.state(), None);
            let proposal = state.store.edition_proposal("edition-1").unwrap();
            assert_eq!(proposal.child_edition, "CHILD");
            assert!(proposal.opened_on.is_some());
            assert!(
                state
                    .settle(&cx, &created, &development())
                    .await
                    .unwrap()
                    .is_empty()
            );
        });
    }

    #[test]
    fn an_open_without_an_edition_is_released_only_after_its_session_ended() {
        run(async {
            let cx = Cx::current().unwrap();
            let state = unsettled(&cx, EditionOperationKind::Open).await;
            let connected = Catalog {
                recorded_session: true,
                ..Default::default()
            };
            let unreadable = Catalog {
                sessions_denied: Some(|| {
                    DbError::ServerQuery("ORA-00942: table or view does not exist".into())
                }),
                ..Default::default()
            };
            for conn in [connected, unreadable] {
                let error = state.settle(&cx, &conn, &development()).await.unwrap_err();
                assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
                assert!(
                    error
                        .next_steps
                        .iter()
                        .any(|step| step.contains("GV_$SESSION")),
                    "{error:?}"
                );
                assert_eq!(state.state(), Some(OperationState::OutcomeUnknown));
            }
            let lost = Catalog {
                sessions_denied: Some(|| DbError::ConnectionLost("synthetic loss".into())),
                ..Default::default()
            };
            let error = state.settle(&cx, &lost, &development()).await.unwrap_err();
            assert_eq!(error.error_class, ErrorClass::Transient);
            assert_eq!(state.state(), Some(OperationState::OutcomeUnknown));

            let moved = Catalog {
                default: "OTHER",
                ..Default::default()
            };
            let requests = state.settle(&cx, &moved, &development()).await.unwrap();
            assert!(requests.is_empty());
            assert_eq!(state.state(), None);
            assert!(state.store.edition_proposal("edition-1").is_err());
        });
    }

    #[test]
    fn an_operation_that_was_never_sent_is_released_without_reading_oracle() {
        run(async {
            let cx = Cx::current().unwrap();
            for kind in [EditionOperationKind::Open, EditionOperationKind::Stage] {
                let (state, prepared) = prepared(&cx, kind).await;
                drop(prepared);
                let trail = Trail::default();
                // Its session is still there and its edition exists, which
                // would block an operation that may have been sent.
                let conn = Catalog {
                    child: kind == EditionOperationKind::Stage,
                    recorded_session: true,
                    ..Default::default()
                };
                let requests = state
                    .settle_audited(&cx, &conn, &development(), &trail)
                    .await
                    .unwrap();
                assert!(requests.is_empty());
                assert_eq!(state.state(), None);
                assert_eq!(
                    trail.outcomes(),
                    [AuditOutcome::Pending, AuditOutcome::Succeeded]
                );
            }
            // Without a record, the operation is not closed.
            let (state, prepared) = prepared(&cx, EditionOperationKind::Open).await;
            drop(prepared);
            let broken = Trail {
                broken: true,
                ..Default::default()
            };
            let settled = state
                .settle_audited(&cx, &Catalog::default(), &development(), &broken)
                .await;
            assert!(settled.is_err());
            let open = state.journal.unresolved().unwrap();
            assert_eq!(open.len(), 1);
            assert!(!open[0].dispatch_may_have_started);
        });
    }

    #[test]
    fn proof_about_one_statement_lifts_only_the_quarantine_of_that_statement() {
        run(async {
            let cx = Cx::current().unwrap();
            type Prepare = fn(&SyncMutex<Option<ConnectionQuarantine>>);
            let statement: Prepare =
                |q| mark_statement_effect_unknown(q, "its effect is unknown".into()).unwrap();
            let later: Prepare = |q| {
                mark_statement_effect_unknown(q, "its effect is unknown".into()).unwrap();
                mark_connection_quarantined(q, AuditOutcome::Failed, "lost cleanup").unwrap();
            };
            let earlier: Prepare = |q| {
                mark_connection_quarantined(q, AuditOutcome::RolledBack, "lost reply").unwrap();
                mark_statement_effect_unknown(q, "its effect is unknown".into()).unwrap();
            };
            for (prepare, lifted) in [(statement, true), (later, false), (earlier, false)] {
                let quarantine = SyncMutex::new(None);
                prepare(&quarantine);
                let error = ErrorEnvelope::new(ErrorClass::Internal, "ORA-01031: refused")
                    .with_statement_outcome(StatementOutcome::DdlOutcomeUnknown);
                let (_, outcome) = settle_error(
                    &cx,
                    &Catalog::default(),
                    &quarantine,
                    error,
                    Some(&session()),
                    async { Ok(true) },
                )
                .await;
                assert_eq!(quarantine.lock().unwrap().is_none(), lifted);
                assert_eq!(outcome == StatementOutcome::RolledBack, lifted);
            }
        });
    }

    #[test]
    fn only_the_same_session_and_an_unchanged_catalog_settle_an_oracle_error() {
        run(async {
            let cx = Cx::current().unwrap();
            let other = EditionSession {
                audit_id: "4712".into(),
                instance: "1".into(),
            };
            let lost = Catalog {
                sessions_denied: Some(|| DbError::ConnectionLost("synthetic loss".into())),
                ..Default::default()
            };
            let here = Catalog::default;
            const ORACLE: &str = "outcome unknown: ORA-01031: insufficient privileges";
            for (conn, message, recorded, unchanged, settled) in [
                (here(), ORACLE, Some(session()), Ok(true), true),
                (here(), ORACLE, Some(session()), Ok(false), false),
                (here(), ORACLE, Some(session()), Err(()), false),
                (here(), ORACLE, Some(other), Ok(true), false),
                (here(), ORACLE, None, Ok(true), false),
                (here(), "no answer", Some(session()), Ok(true), false),
                (lost, ORACLE, Some(session()), Ok(true), false),
            ] {
                let quarantine = SyncMutex::new(Some(ConnectionQuarantine {
                    outcome: AuditOutcome::UnknownDiscarded,
                    message: "synthetic".into(),
                    recycle_allowed: false,
                    only_statement_effect: true,
                }));
                let error = ErrorEnvelope::new(ErrorClass::Internal, message)
                    .with_statement_outcome(StatementOutcome::DdlOutcomeUnknown);
                let unchanged = async { unchanged.map_err(|()| unavailable("synthetic")) };
                let (error, outcome) =
                    settle_error(&cx, &conn, &quarantine, error, recorded.as_ref(), unchanged)
                        .await;
                assert_eq!(
                    outcome == StatementOutcome::RolledBack,
                    settled,
                    "{error:?}"
                );
                assert_eq!(quarantine.lock().unwrap().is_none(), settled);
                if settled {
                    assert_eq!(error.error_class, ErrorClass::InsufficientPrivilege);
                } else {
                    assert_eq!(outcome, StatementOutcome::DdlOutcomeUnknown);
                }
            }
        });
    }

    #[test]
    fn a_running_operation_is_left_alone() {
        run(async {
            let cx = Cx::current().unwrap();
            let state = unsettled(&cx, EditionOperationKind::Open).await;
            let mut record = state.journal.unresolved().unwrap().remove(0);
            assert!(require_idle(&record).is_ok());
            for running in [OperationState::Executing, OperationState::Reconciling] {
                record.state = running;
                assert!(require_idle(&record).is_err());
            }
        });
    }

    #[test]
    fn an_unanswered_stage_blocks_an_open_until_its_edition_is_gone() {
        run(async {
            let cx = Cx::current().unwrap();
            let state = unsettled(&cx, EditionOperationKind::Stage).await;
            let present = Catalog {
                child: true,
                ..Default::default()
            };
            let error = state
                .settle(&cx, &present, &development())
                .await
                .unwrap_err();
            assert!(error.message.contains("edition-1"), "{error:?}");
            let connected = Catalog {
                recorded_session: true,
                ..Default::default()
            };
            let still_running = state.settle(&cx, &connected, &development()).await;
            assert!(still_running.is_err());
            assert_eq!(state.state(), Some(OperationState::OutcomeUnknown));
            let gone = Catalog::default();
            let requests = state.settle(&cx, &gone, &development()).await.unwrap();
            assert!(requests.is_empty());
            assert_eq!(state.state(), None);
        });
    }
}
