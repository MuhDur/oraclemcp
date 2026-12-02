use super::*;
use oraclemcp_audit::{
    AuditError, AuditOutcome, AuditRecord, AuditSink, AuditSubject, MemoryAuditSink, SigningKey,
    VerifyOutcome, verify_records,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

/// Share one `MemoryAuditSink` between the `Auditor` (which owns a
/// `Box<dyn AuditSink>`) and the test (which inspects the records).
struct SharedSink(Arc<MemoryAuditSink>);
impl AuditSink for SharedSink {
    fn append(&self, r: &AuditRecord) -> Result<(), AuditError> {
        self.0.append(r)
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

pub(super) fn auditor_with_sink() -> (Arc<Auditor>, Arc<MemoryAuditSink>) {
    let sink = Arc::new(MemoryAuditSink::new());
    let key = SigningKey::new("test-key", b"0123456789abcdef0123456789abcdef".to_vec())
        .expect("valid test key");
    let auditor = Arc::new(Auditor::new(Box::new(SharedSink(sink.clone())), key));
    (auditor, sink)
}

/// Ceiling permits DDL but the session starts read-only, so a level increase
/// is gated by step-up (the path that A8 must audit).
fn escalatable_read_only() -> SessionLevelState {
    SessionLevelState::new(OperatingLevel::Ddl, false)
}

fn dispatcher_with(level: SessionLevelState, auditor: Arc<Auditor>) -> OracleDispatcher {
    dispatcher_with_conn(Box::new(OneRowMock), level, auditor)
}

fn dispatcher_with_conn(
    conn: Box<dyn OracleConnection>,
    level: SessionLevelState,
    auditor: Arc<Auditor>,
) -> OracleDispatcher {
    OracleDispatcher::new_switchable(
        conn,
        Some("dev".to_owned()),
        level,
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
    )
    .with_auditor(auditor)
}

pub(super) async fn generated_read_guard_refusal_with_audit(
    cx: &Cx,
) -> (ErrorEnvelope, Vec<AuditRecord>) {
    let (auditor, sink) = auditor_with_sink();
    let subject = system_generated_read_subject();
    let catalog_cache = OracleCatalogResolverCache::new();
    let quarantine = SyncMutex::new(None);
    let guarded = GuardedGeneratedReadConn {
        inner: &OneRowMock,
        catalog_cache: &catalog_cache,
        audit: GeneratedReadAuditCtx {
            entry: AuditEntryCtx {
                auditor: Some(&auditor),
                subject: &subject,
                db_evidence: None,
                impact: None,
            },
            tool: "oracle_describe",
            quarantine: &quarantine,
        },
    };
    let error = guarded
        .query_rows_with_provenance(
            cx,
            "SELECT 1 FROM dual",
            &[],
            ReadQueryProvenance::ServerRead,
            None,
        )
        .await
        .expect_err("metadata boundary refuses application SQL");
    (error.into_envelope(), sink.records())
}

struct FailingSink;
impl AuditSink for FailingSink {
    fn append(&self, _r: &AuditRecord) -> Result<(), AuditError> {
        Err(AuditError::Io("test audit sink failure".to_owned()))
    }
    fn flush(&self) -> Result<(), AuditError> {
        Ok(())
    }
}

fn failing_auditor() -> Arc<Auditor> {
    let key = SigningKey::new("test-key", b"0123456789abcdef0123456789abcdef".to_vec())
        .expect("valid test key");
    Arc::new(Auditor::new(Box::new(FailingSink), key))
}

fn mask_all_policy() -> ResultMaskingPolicy {
    ResultMaskingPolicy::new(Vec::new(), true).with_profile("dev")
}

fn preview_confirm_with_context(
    dispatcher: &OracleDispatcher,
    context: DispatchContext<'_>,
    sql: &str,
) -> String {
    dispatcher
        .dispatch_with_context(
            "oracle_preview_sql",
            json!({ "sql": sql, "commit": true }),
            context,
        )
        .expect("preview")
        .pointer("/execute_confirmation/confirm")
        .and_then(Value::as_str)
        .expect("preview minted execute grant")
        .to_owned()
}

#[test]
fn served_write_appends_pending_then_signed_outcome() {
    let (auditor, sink) = auditor_with_sink();
    let dispatcher = dispatcher_with(ddl_level(), auditor);
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let confirm = preview_confirm(&dispatcher, sql);
    let out = dispatcher
        .dispatch(
            "execute_approved",
            json!({ "sql": sql, "token": confirm, "commit": true }),
        )
        .expect("write dispatches");
    assert!(out.is_object());

    let all_recs = sink.records();
    assert_eq!(
        all_recs
            .iter()
            .filter(|record| record.tool == "impact_probe")
            .count(),
        4
    );
    let recs = all_recs
        .into_iter()
        .filter(|record| record.tool != "impact_probe")
        .collect::<Vec<_>>();
    assert_eq!(
        recs.len(),
        2,
        "a served write logs Pending then its outcome"
    );
    assert_eq!(recs[0].outcome, AuditOutcome::Pending);
    assert_eq!(recs[1].outcome, AuditOutcome::Succeeded);
    // Hash chain links pre -> post.
    assert_eq!(recs[1].prev_hash, recs[0].entry_hash);
    // Every served record is signed by the keyed MAC (not forgeable by a
    // bare recompute-from-genesis).
    assert!(recs[0].signature.is_some(), "pre record is signed");
    assert!(recs[1].signature.is_some(), "post record is signed");
    assert_eq!(recs[1].key_id.as_deref(), Some("test-key"));
    // The SQL bytes are never stored verbatim — only the digest + preview.
    assert!(recs[1].sql_sha256.starts_with("sha256:"));
}

#[test]
fn caller_supplied_identity_cannot_change_audit_subject_or_db_evidence() {
    let (auditor, sink) = auditor_with_sink();
    let state = Arc::new(ExecState::default());
    let dispatcher = dispatcher_with_conn(
        Box::new(ExecRecordingMock::new(state.clone())),
        ddl_level(),
        auditor,
    );
    let context = DispatchContext::default()
        .with_http_session_id("mcp-session-1")
        .with_principal_key("oauth:subject-hash")
        .with_lane_identity("lane-1", 7);
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let preview_spoof = dispatcher
        .dispatch_with_context(
            "oracle_preview_sql",
            json!({ "sql": sql, "agent_identity": "attacker" }),
            context,
        )
        .expect_err("preview rejects caller-supplied identity");
    assert_eq!(preview_spoof.error_class, ErrorClass::InvalidArguments);
    let confirm = preview_confirm_with_context(&dispatcher, context, sql);
    let before_rejected = sink.records().len();

    let rejected = dispatcher
        .dispatch_with_context(
            "execute_approved",
            json!({
                "token": confirm.clone(),
                "commit": true,
                "agent_identity": "attacker",
                "operator_name": "HumanOperator",
                "label": "spoofed",
            }),
            context,
        )
        .expect_err("caller-supplied identity fields are undeclared");
    assert_eq!(rejected.error_class, ErrorClass::InvalidArguments);
    assert!(rejected.message.contains("agent_identity"), "{rejected:?}");
    assert!(rejected.message.contains("operator_name"), "{rejected:?}");
    assert!(rejected.message.contains("label"), "{rejected:?}");
    assert_eq!(
        sink.records().len(),
        before_rejected,
        "rejected arguments cannot reach the audit or DB write path"
    );

    dispatcher
        .dispatch_with_context(
            "execute_approved",
            json!({ "token": confirm, "commit": true }),
            context,
        )
        .expect("clean write dispatches");

    let all_recs = sink.records();
    assert_eq!(
        all_recs
            .iter()
            .filter(|record| record.tool == "impact_probe")
            .count(),
        4
    );
    let recs = all_recs
        .into_iter()
        .filter(|record| record.tool != "impact_probe")
        .collect::<Vec<_>>();
    assert_eq!(recs.len(), 2);
    let expected_subject = AuditSubject::new("oauth", "subject-hash").with_authn_method("oauth");
    for rec in &recs {
        assert_eq!(rec.subject, expected_subject);
        assert_eq!(rec.agent_identity, "oauth:subject-hash");
        assert!(
            !rec.agent_identity.contains("attacker")
                && !rec.agent_identity.contains("HumanOperator")
                && !rec.agent_identity.contains("spoofed")
        );
        let evidence = rec.db_evidence.as_ref().expect("DB evidence captured");
        assert_eq!(evidence.availability.as_deref(), Some("captured"));
        assert_eq!(evidence.db_unique_name.as_deref(), Some("ORCL23A"));
        assert_eq!(evidence.service_name.as_deref(), Some("freepdb1"));
        assert_eq!(evidence.instance_name.as_deref(), Some("free"));
        assert_eq!(evidence.session_user.as_deref(), Some("APP"));
        assert_eq!(evidence.proxy_user.as_deref(), Some("MCP_PROXY"));
        assert_eq!(evidence.sid.as_deref(), Some("101"));
        assert_eq!(evidence.serial_number.as_deref(), Some("202"));
        assert_eq!(evidence.client_identifier.as_deref(), Some("oauth-subject"));
        assert_eq!(evidence.module.as_deref(), Some("oraclemcp-test"));
        assert_eq!(evidence.action.as_deref(), Some("execute"));
    }
}

#[test]
fn served_read_is_audited_with_a_replay_scn() {
    let (auditor, sink) = auditor_with_sink();
    let dispatcher = dispatcher_with(ddl_level(), auditor);
    let _ = dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect("read dispatches");
    let records = sink.records();
    assert_eq!(records.len(), 2, "a read logs Pending then Succeeded");
    assert_eq!(records[0].outcome, AuditOutcome::Pending);
    assert_eq!(records[1].outcome, AuditOutcome::Succeeded);
    assert_eq!(records[0].observed_scn, Some(424_242));
    assert_eq!(records[1].observed_scn, Some(424_242));
    assert_eq!(records[1].prev_hash, records[0].entry_hash);
    let certificates = sink.certificates();
    assert!(
        certificates
            .iter()
            .zip(&records)
            .all(|(certificate, record)| {
                certificate
                    .as_ref()
                    .is_some_and(|certificate| certificate.matches_record(record))
            })
    );
}

#[test]
fn serialized_audit_failure_cause_omits_error_sql_and_identifiers() {
    let (auditor, sink) = auditor_with_sink();
    let subject = system_generated_read_subject();
    let failure = ErrorEnvelope::new(
        ErrorClass::Internal,
        "ORA-00904: SELECT SECRET_COLUMN_SENTINEL FROM PRIVATE_TABLE_SENTINEL",
    )
    .with_ora_code(904)
    .with_structured_reason(
        StructuredReason::new(ReasonCategory::Other)
            .with_offending_construct("IDENTIFIER_SENTINEL"),
    );

    append_audit_with_observed_scn_and_failure(
        AuditEntryCtx {
            auditor: Some(&auditor),
            subject: &subject,
            db_evidence: None,
            impact: None,
        },
        "oracle_describe",
        "SELECT 1 FROM dual",
        "READ_ONLY",
        None,
        AuditOutcome::Failed,
        None,
        Some(&failure),
    )
    .expect("failed operation appends a signed audit record");

    let records = sink.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].outcome, AuditOutcome::Failed);
    let cause = records[0]
        .failure
        .as_ref()
        .expect("failed record carries a typed cause");
    assert_eq!(cause.error_class(), "INTERNAL");
    assert_eq!(cause.ora_code(), Some(904));
    assert_eq!(cause.reason_category(), Some("OTHER"));

    let serialized = serde_json::to_string(&records[0]).expect("record serializes");
    for secret in [
        "SECRET_COLUMN_SENTINEL",
        "PRIVATE_TABLE_SENTINEL",
        "IDENTIFIER_SENTINEL",
    ] {
        assert!(!serialized.contains(secret), "audit record leaked {secret}");
    }
}

struct GeneratedCatalogInvalidIdentifier {
    generated_queries: Arc<AtomicUsize>,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for GeneratedCatalogInvalidIdentifier {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        _binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if sql.to_ascii_lowercase().contains("all_tab_cols") {
            self.generated_queries.fetch_add(1, Ordering::SeqCst);
            Err(DbError::Query(
                "ORA-00904: \"GENERATED_COLUMN_SENTINEL\": invalid identifier".to_owned(),
            ))
        } else {
            Ok(Vec::new())
        }
    }

    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

#[test]
fn dispatcher_catalog_ora_00904_is_not_caller_syntax_error() {
    let generated_queries = Arc::new(AtomicUsize::new(0));
    let connection = GeneratedCatalogInvalidIdentifier {
        generated_queries: Arc::clone(&generated_queries),
    };
    let dispatcher = OracleDispatcher::new(Box::new(connection));
    let error = dispatcher
        .dispatch("oracle_describe", json!({"owner": "APP", "table": "T"}))
        .expect_err("generated dictionary SQL returns the mock Oracle failure");

    assert!(generated_queries.load(Ordering::SeqCst) > 0);
    assert_eq!(error.error_class, ErrorClass::Internal);
    assert_eq!(error.ora_code, Some(904));
    assert!(!error.message.contains("GENERATED_COLUMN_SENTINEL"));
}

/// F-S1 discriminating fixture: a profile whose Oracle account lacks
/// EXECUTE on `SYS.DBMS_FLASHBACK`. Every other read succeeds normally
/// (mirroring [`OneRowMock`]); only `DBMS_FLASHBACK.GET_SYSTEM_CHANGE_NUMBER`
/// fails ORA-00904 — the exact real-world capability gap F-S1 targets.
/// Before the fix, `AsOf::current_system_change_number` caught this ORA
/// code and silently re-issued `V$DATABASE.CURRENT_SCN` under the same
/// `Ok` result; this mock has no branch for that legacy query, so a
/// regression back to the silent substitution would surface as a parse
/// failure ("Oracle returned no current system change number") rather
/// than quietly succeeding.
struct ScnCapabilityUnavailableMock;
#[async_trait::async_trait(?Send)]
impl OracleConnection for ScnCapabilityUnavailableMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        if sql == "SELECT SYS.DBMS_FLASHBACK.GET_SYSTEM_CHANGE_NUMBER AS OBSERVED_SCN FROM SYS.DUAL"
        {
            return Err(DbError::Query(
                "ORA-00904: \"SYS\".\"DBMS_FLASHBACK\": invalid identifier".to_owned(),
            ));
        }
        Ok(vec![OracleRow {
            columns: vec![(
                "C".to_owned(),
                OracleCell::new("NUMBER", Some("1".to_owned())),
            )],
        }])
    }
    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

/// Counting SCN fixture for the generation-cache wiring. The served query and
/// dictionary proof use the same synthetic semantics as `OneRowMock`; only
/// the server-owned SCN expression is controlled by the test.
struct ScnCapabilityCountingMock {
    scn_queries: Arc<std::sync::atomic::AtomicUsize>,
    unavailable: Arc<std::sync::atomic::AtomicBool>,
    empty: Arc<std::sync::atomic::AtomicBool>,
    sqls: Arc<std::sync::Mutex<Vec<String>>>,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for ScnCapabilityCountingMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.sqls.lock().expect("SQL recorder").push(sql.to_owned());
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        if sql
            .to_ascii_lowercase()
            .contains("get_system_change_number")
        {
            self.scn_queries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.empty.load(std::sync::atomic::Ordering::SeqCst) {
                return Ok(Vec::new());
            }
            if self.unavailable.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(DbError::Query(
                    "ORA-00904: \"SYS\".\"DBMS_FLASHBACK\": invalid identifier".to_owned(),
                ));
            }
            return Ok(vec![OracleRow {
                columns: vec![(
                    "OBSERVED_SCN".to_owned(),
                    OracleCell::new("NUMBER", Some("424242".to_owned())),
                )],
            }]);
        }
        Ok(vec![OracleRow {
            columns: vec![(
                "C".to_owned(),
                OracleCell::new("NUMBER", Some("1".to_owned())),
            )],
        }])
    }
    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

fn counting_scn_dispatcher(
    auditor: Arc<Auditor>,
    unavailable: Arc<std::sync::atomic::AtomicBool>,
    empty: Arc<std::sync::atomic::AtomicBool>,
) -> (OracleDispatcher, Arc<std::sync::atomic::AtomicUsize>) {
    let scn_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dispatcher = dispatcher_with_conn(
        Box::new(ScnCapabilityCountingMock {
            scn_queries: Arc::clone(&scn_queries),
            unavailable,
            empty,
            sqls: Arc::new(std::sync::Mutex::new(Vec::new())),
        }),
        ddl_level(),
        auditor,
    );
    (dispatcher, scn_queries)
}

fn dispatcher_scn_capability(dispatcher: &OracleDispatcher) -> ScnCapability {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds")
        .block_on(async {
            let cx = Cx::current().expect("runtime installs Cx");
            dispatcher
                .state
                .lock(&cx)
                .await
                .expect("dispatcher state lock")
                .catalog_cache
                .scn_capability()
        })
}

#[test]
fn issue46_failed_degradation_audit_does_not_cache_unaudited_capability() {
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    runtime.block_on(async {
        let cx = Cx::current().expect("runtime installs Cx");
        let auditor = failing_auditor();
        let subject = system_generated_read_subject();
        let cache = OracleCatalogResolverCache::new();
        let scn_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let connection = ScnCapabilityCountingMock {
            scn_queries: Arc::clone(&scn_queries),
            unavailable: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            empty: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            sqls: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let ctx = AuditEntryCtx {
            auditor: Some(&auditor),
            subject: &subject,
            db_evidence: None,
            impact: None,
        };
        for attempt in 1..=2 {
            let error = observed_scn_for_audit(&cx, &connection, &cache, ctx)
                .await
                .expect_err("each unaudited degradation must refuse");
            assert!(
                error
                    .into_envelope()
                    .message
                    .contains("audit append failed")
            );
            assert_eq!(
                cache.scn_capability(),
                ScnCapability::Unprobed,
                "failed append must not publish a cached, unaudited degradation"
            );
            assert_eq!(
                scn_queries.load(std::sync::atomic::Ordering::SeqCst),
                attempt
            );
        }
        let (healthy_auditor, sink) = auditor_with_sink();
        let ctx = AuditEntryCtx {
            auditor: Some(&healthy_auditor),
            subject: &subject,
            db_evidence: None,
            impact: None,
        };
        for _ in 0..2 {
            assert_eq!(
                observed_scn_for_audit(&cx, &connection, &cache, ctx)
                    .await
                    .expect("durably recorded degradation"),
                None
            );
        }
        assert_eq!(scn_queries.load(std::sync::atomic::Ordering::SeqCst), 3);
        assert!(matches!(
            cache.scn_capability(),
            ScnCapability::NotGranted { .. }
        ));
        let records = sink.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].tool, "scn_capability_probe");
        assert_eq!(records[0].outcome, AuditOutcome::Failed);
    });
}

#[test]
fn issue46_reconnect_reprobes_once() {
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    runtime.block_on(async {
        let cx = Cx::current().expect("runtime installs Cx");
        let (auditor, _sink) = auditor_with_sink();
        let subject = system_generated_read_subject();
        let cache = OracleCatalogResolverCache::new();
        let scn_queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let connection = ScnCapabilityCountingMock {
            scn_queries: Arc::clone(&scn_queries),
            unavailable: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            empty: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            sqls: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let ctx = AuditEntryCtx {
            auditor: Some(&auditor),
            subject: &subject,
            db_evidence: None,
            impact: None,
        };
        assert_eq!(
            observed_scn_for_audit(&cx, &connection, &cache, ctx)
                .await
                .expect("degraded SCN"),
            None
        );
        assert_eq!(scn_queries.load(std::sync::atomic::Ordering::SeqCst), 1);
        cache.invalidate(CatalogInvalidation::Reconnect);
        assert_eq!(
            observed_scn_for_audit(&cx, &connection, &cache, ctx)
                .await
                .expect("reconnected degraded SCN"),
            None
        );
        assert_eq!(scn_queries.load(std::sync::atomic::Ordering::SeqCst), 2);
    });
}

#[test]
fn scn_never_substitutes_v_database() {
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    runtime.block_on(async {
        let cx = Cx::current().expect("runtime installs Cx");
        let (auditor, _sink) = auditor_with_sink();
        let subject = system_generated_read_subject();
        let cache = OracleCatalogResolverCache::new();
        let sqls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let connection = ScnCapabilityCountingMock {
            scn_queries: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            unavailable: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            empty: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            sqls: Arc::clone(&sqls),
        };
        let ctx = AuditEntryCtx {
            auditor: Some(&auditor),
            subject: &subject,
            db_evidence: None,
            impact: None,
        };
        assert_eq!(
            observed_scn_for_audit(&cx, &connection, &cache, ctx)
                .await
                .expect("degraded SCN"),
            None
        );
        assert!(
            sqls.lock()
                .expect("SQL recorder")
                .iter()
                .all(|sql| !sql.to_ascii_uppercase().contains("V$DATABASE.CURRENT_SCN"))
        );
    });
}

/// F-S1 / SEC-4 discriminating test (bead oraclemcp-eng-program-bp8ia.8.3):
/// when the SCN-capture capability is absent, `oracle_query` must degrade
/// EXPLICITLY and AUDIT the degradation — never silently substitute a
/// different SQL source under an unmarked `Ok`. Before the fix this test
/// fails: the pre-fix probe swallowed ORA-00904 internally and returned a
/// plain `Some(424242)`-shaped success indistinguishable from the
/// capability actually being present, so none of the assertions below
/// (the dedicated `scn_capability_probe` record, or `observed_scn: None`
/// on the read's own records) would hold.
#[test]
fn scn_capability_absent_degrades_explicitly_and_audits_instead_of_silently_falling_back() {
    let (auditor, sink) = auditor_with_sink();
    let dispatcher =
        dispatcher_with_conn(Box::new(ScnCapabilityUnavailableMock), ddl_level(), auditor);
    let out = dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect("a missing DBMS_FLASHBACK grant degrades the read; it must not refuse it");
    assert!(
        out.get("rows").is_some(),
        "F-S1 degrades explicitly rather than blocking every audited profile \
             that has not granted DBMS_FLASHBACK"
    );
    assert!(
        out.get("observed_scn").is_none_or(|v| v.is_null()),
        "no SCN was captured, so none is echoed to the client"
    );

    let records = sink.records();
    assert_eq!(
        records.len(),
        3,
        "an explicit degradation marker, then Pending then Succeeded for the read itself"
    );
    assert_eq!(records[0].tool, "scn_capability_probe");
    assert_eq!(records[0].outcome, AuditOutcome::Failed);
    assert_eq!(
        records[0].observed_scn, None,
        "the probe failure record carries no SCN"
    );
    assert_eq!(records[1].tool, "oracle_query");
    assert_eq!(records[1].outcome, AuditOutcome::Pending);
    assert_eq!(records[2].tool, "oracle_query");
    assert_eq!(records[2].outcome, AuditOutcome::Succeeded);
    assert_eq!(
        records[1].observed_scn, None,
        "the read is audited without ever fabricating a substitute SCN"
    );
    assert_eq!(records[2].observed_scn, None);
    assert_eq!(records[2].prev_hash, records[1].entry_hash);

    // The verdict certificate still binds the (SCN-less) read records —
    // the read stays proof-carrying even in the degraded case.
    let certificates = sink.certificates();
    assert!(
        certificates[1]
            .as_ref()
            .is_some_and(|certificate| certificate.matches_record(&records[1])),
        "Pending record still carries a bound verdict certificate"
    );
    assert!(
        certificates[2]
            .as_ref()
            .is_some_and(|certificate| certificate.matches_record(&records[2])),
        "Succeeded record still carries a bound verdict certificate"
    );
}

#[test]
fn issue46_not_granted_probe_runs_once_per_generation() {
    let unavailable = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let empty = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (auditor, _sink) = auditor_with_sink();
    let (dispatcher, scn_queries) = counting_scn_dispatcher(auditor, unavailable, empty);
    dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect("missing SCN capability degrades the served read");
    assert!(matches!(
        dispatcher_scn_capability(&dispatcher),
        ScnCapability::NotGranted { .. }
    ));
    assert_eq!(scn_queries.load(std::sync::atomic::Ordering::SeqCst), 1);
    for _ in 0..2 {
        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("missing SCN capability degrades the served read");
    }
    assert_eq!(scn_queries.load(std::sync::atomic::Ordering::SeqCst), 1);
}

#[test]
fn issue46_not_granted_audited_once_per_generation() {
    let unavailable = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let empty = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (auditor, sink) = auditor_with_sink();
    let (dispatcher, _) = counting_scn_dispatcher(auditor, unavailable, empty);
    for _ in 0..3 {
        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("missing SCN capability degrades the served read");
    }
    let records = sink.records();
    assert_eq!(
        records
            .iter()
            .filter(|record| record.tool == "scn_capability_probe")
            .count(),
        1
    );
    assert_eq!(
        records
            .iter()
            .filter(|record| record.tool == "oracle_query")
            .count(),
        6
    );
    assert!(
        records
            .iter()
            .filter(|record| record.tool == "oracle_query")
            .all(|record| record.observed_scn.is_none())
    );
}

#[test]
fn issue46_granted_session_reads_scn_per_audited_read() {
    let unavailable = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let empty = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (auditor, sink) = auditor_with_sink();
    let (dispatcher, scn_queries) = counting_scn_dispatcher(auditor, unavailable, empty);
    for _ in 0..3 {
        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("granted SCN capability serves the read");
    }
    assert_eq!(scn_queries.load(std::sync::atomic::Ordering::SeqCst), 3);
    assert!(
        sink.records()
            .iter()
            .filter(|record| record.tool == "oracle_query")
            .all(|record| record.observed_scn == Some(424_242))
    );
}

#[test]
fn issue46_empty_scn_result_is_desync_not_cached() {
    let unavailable = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let empty = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let (auditor, _sink) = auditor_with_sink();
    let (dispatcher, scn_queries) = counting_scn_dispatcher(auditor, unavailable, empty);
    let response = dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect("a proven read transparently re-leases after its SCN preflight loses the wire");
    assert_eq!(response["rows"][0]["SCHEMA_NAME"], json!("APP"));
    assert_eq!(scn_queries.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(
        dispatcher_scn_capability(&dispatcher),
        ScnCapability::Granted
    );
}

#[test]
fn issue46_revoked_capability_downgrades_and_audits_once() {
    let unavailable = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let empty = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (auditor, sink) = auditor_with_sink();
    let (dispatcher, scn_queries) =
        counting_scn_dispatcher(auditor, Arc::clone(&unavailable), empty);
    dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect("initial granted capability serves the read");
    unavailable.store(true, std::sync::atomic::Ordering::SeqCst);
    for _ in 0..2 {
        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("revoked capability degrades the served read");
    }
    assert_eq!(scn_queries.load(std::sync::atomic::Ordering::SeqCst), 2);
    let records = sink.records();
    assert_eq!(
        records
            .iter()
            .filter(|record| record.tool == "scn_capability_probe")
            .count(),
        1
    );
    let reads: Vec<_> = records
        .iter()
        .filter(|record| record.tool == "oracle_query")
        .collect();
    assert_eq!(reads[0].observed_scn, Some(424_242));
    assert!(
        reads[2..]
            .iter()
            .all(|record| record.observed_scn.is_none())
    );
}

#[test]
fn masked_read_carries_audit_bound_certificate() {
    let (auditor, sink) = auditor_with_sink();
    let dispatcher =
        dispatcher_with(ddl_level(), auditor).with_result_masking_policy(Some(mask_all_policy()));

    let out = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT owner FROM all_objects" }),
        )
        .expect("masked read dispatches");

    let certificate = out["mask_certificate"]
        .as_object()
        .expect("masked response carries certificate");
    let audit_entry_hash = certificate["audit_entry_hash"]
        .as_str()
        .expect("certificate names audit entry hash");
    assert_eq!(certificate["profile"], json!("dev"));
    assert!(
        certificate["policy_id"]
            .as_str()
            .is_some_and(|policy_id| policy_id.starts_with("sha256:"))
    );
    assert!(
        certificate["decisions"]
            .as_array()
            .is_some_and(|decisions| !decisions.is_empty()),
        "certificate records column decisions"
    );
    assert!(
        !out["rows"].to_string().contains("EMPLOYEES"),
        "masked data must not leak original row values"
    );

    let records = sink.records();
    assert_eq!(
        records.len(),
        2,
        "masked read appends Pending then certificate-bound Succeeded records"
    );
    let record = &records[1];
    assert_eq!(records[0].outcome, AuditOutcome::Pending);
    assert_eq!(record.tool, "oracle_query");
    assert_eq!(record.danger_level, "READ_ONLY");
    assert_eq!(record.outcome, AuditOutcome::Succeeded);
    assert_eq!(record.observed_scn, Some(424_242));
    assert_eq!(audit_entry_hash, record.entry_hash);
    assert!(record.hash_is_valid(), "audit certificate is hash-covered");
    let audited = record
        .result_masking
        .as_ref()
        .expect("audit record stores mask certificate");
    assert_eq!(audited.profile.as_deref(), Some("dev"));
    assert_eq!(
        audited.policy_id.as_str(),
        certificate["policy_id"].as_str().expect("policy id")
    );
    assert_eq!(
        audited.decisions.len(),
        certificate["decisions"].as_array().unwrap().len()
    );
}

#[test]
fn issue53_sample_rows_masked_and_certified() {
    let (auditor, sink) = auditor_with_sink();
    let dispatcher =
        dispatcher_with(ddl_level(), auditor).with_result_masking_policy(Some(mask_all_policy()));

    let sampled = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({"owner": "APP", "table": "EMPLOYEES", "max_rows": 1}),
        )
        .expect("ordinary table sample passes the same governed read path");
    assert_eq!(sampled["owner"], json!("APP"));
    assert_eq!(sampled["table"], json!("EMPLOYEES"));
    assert_eq!(sampled["row_count"], json!(1));
    assert!(!sampled["rows"].to_string().contains("EMPLOYEES"));
    let certificate = sampled["mask_certificate"]
        .as_object()
        .expect("masked sample carries a certificate");
    let records = sink.records();
    let completed = records.last().expect("sample has a completed audit record");
    assert_eq!(completed.tool, "oracle_sample_rows");
    assert_eq!(completed.outcome, AuditOutcome::Succeeded);
    assert_eq!(certificate["audit_entry_hash"], json!(completed.entry_hash));
    assert!(completed.result_masking.is_some());
    write_executor_test_artifact(
        "issue53_sample_rows_masked_and_certified",
        &[json!({
            "case_id": "issue53_sample_rows_masked_and_certified",
            "expected": {"row_count": 1, "unmasked_value_visible": false, "certificate_bound": true},
            "actual": {
                "row_count": sampled["row_count"],
                "unmasked_value_visible": sampled["rows"].to_string().contains("EMPLOYEES"),
                "certificate_bound": certificate["audit_entry_hash"] == json!(completed.entry_hash),
            },
        })],
    );
}

#[test]
fn custom_read_tool_masked_and_audit_certified() {
    let defs = oraclemcp_core::parse_tools_file(
        r#"
            [[tool]]
            name = "app_customer_lookup"
            description = "Lookup a customer row by id"
            sql = "SELECT id, name FROM app_customers WHERE id = :id"
            output_mode = "rows"

            [[tool.params]]
            name = "id"
            type = "integer"
            required = true
            description = "Customer id"
            "#,
    )
    .expect("custom tool parses");
    let loaded = oraclemcp_core::load_tools(
        &defs,
        &Classifier::engine_free_baseline(ClassifierConfig::new()),
        OperatingLevel::ReadOnly,
    )
    .expect("custom tool loads");
    let (auditor, sink) = auditor_with_sink();
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        CustomToolCatalog::new(loaded),
        None,
    )
    .with_auditor(auditor)
    .with_result_masking_policy(Some(mask_all_policy()));

    let result = dispatcher
        .dispatch("app_customer_lookup", json!({"id": 7}))
        .expect("ordinary custom read is admitted");
    assert_eq!(result["row_count"], json!(1));
    let unmasked_visible = result["rows"].to_string().contains("EMPLOYEES");
    assert!(!unmasked_visible);
    let certificate = result["mask_certificate"]
        .as_object()
        .expect("custom read carries a masking certificate");
    let records = sink.records();
    let completed = records
        .last()
        .expect("custom read has a completed audit record");
    assert_eq!(completed.tool, "app_customer_lookup");
    assert_eq!(completed.outcome, AuditOutcome::Succeeded);
    assert_eq!(certificate["audit_entry_hash"], json!(completed.entry_hash));
    assert!(completed.result_masking.is_some());
    write_executor_test_artifact(
        "custom_read_tool_masked_and_audit_certified",
        &[json!({
            "case_id": "custom_read_tool_masked_and_audit_certified",
            "expected": {"row_count": 1, "unmasked_value_visible": false, "tool": "app_customer_lookup", "certificate_bound": true},
            "actual": {
                "row_count": result["row_count"],
                "unmasked_value_visible": unmasked_visible,
                "tool": completed.tool,
                "certificate_bound": certificate["audit_entry_hash"] == json!(completed.entry_hash),
            },
        })],
    );
}

#[test]
fn read_clob_masked_and_certified() {
    use oraclemcp_db::{ResultMaskingAction, ResultMaskingRule};

    let (auditor, sink) = auditor_with_sink();
    let policy = ResultMaskingPolicy::new(
        vec![
            ResultMaskingRule::column("BODY", ResultMaskingAction::Mask)
                .with_policy_tag("document.body"),
        ],
        true,
    );
    let dispatcher = dispatcher_with(ddl_level(), auditor).with_result_masking_policy(Some(policy));

    let read = dispatcher
        .dispatch(
            "oracle_read_clob",
            json!({
                "owner": "APP",
                "table": "EMPLOYEES",
                "clob_column": "BODY",
                "pk_column": "ID",
                "pk_value": "1",
            }),
        )
        .expect("ordinary table LOB read passes the governed read path");
    assert_eq!(read["clob"]["owner"], json!("APP"));
    assert_eq!(read["clob"]["value"], json!("<masked>"));
    assert_eq!(read["rows"], json!([{ "BODY": "<masked>" }]));
    assert!(!read["clob"].to_string().contains("sensitive document"));
    let certificate = read["mask_certificate"]
        .as_object()
        .expect("masked LOB read carries a certificate");
    assert_eq!(
        certificate["decisions"],
        json!([{
            "column": "BODY", "oracle_type": "CLOB", "action": "mask",
            "source": "rule", "rule_index": 0, "rule_tag": "document.body",
        }])
    );
    let records = sink.records();
    let completed = records
        .last()
        .expect("LOB read has a completed audit record");
    assert_eq!(completed.tool, "oracle_read_clob");
    assert_eq!(completed.outcome, AuditOutcome::Succeeded);
    assert_eq!(certificate["audit_entry_hash"], json!(completed.entry_hash));
    assert!(completed.result_masking.is_some());
    write_executor_test_artifact(
        "read_clob_masked_and_certified",
        &[json!({
            "case_id": "read_clob_masked_and_certified",
            "expected": {"unmasked_value_visible": false, "certificate_bound": true},
            "actual": {
                "unmasked_value_visible": read["clob"].to_string().contains("sensitive document"),
                "certificate_bound": certificate["audit_entry_hash"] == json!(completed.entry_hash),
            },
        })],
    );
}

#[test]
fn read_clob_named_column_rule_tokenizes_the_source_value() {
    use oraclemcp_db::{ProfileMaskingSalt, ResultMaskingAction, ResultMaskingRule};

    let (auditor, sink) = auditor_with_sink();
    let policy = ResultMaskingPolicy::new(
        vec![
            ResultMaskingRule::column("BODY", ResultMaskingAction::Tokenize)
                .with_policy_tag("document.body"),
        ],
        true,
    )
    .with_token_salt(
        ProfileMaskingSalt::new("document-salt", vec![7; 32]).expect("synthetic test salt"),
    );
    let dispatcher = dispatcher_with(ddl_level(), auditor).with_result_masking_policy(Some(policy));
    let read = dispatcher
        .dispatch(
            "oracle_read_clob",
            json!({
                "owner": "APP", "name": "EMPLOYEES", "clob_column": "body",
                "pk_column": "ID", "pk_value": "1",
            }),
        )
        .expect("named CLOB tokenization succeeds");
    let token = read["clob"]["value"].as_str().expect("token value");
    assert!(token.starts_with("tok_v1_"), "{read}");
    assert_eq!(read["rows"][0]["BODY"], json!(token));
    assert!(!read.to_string().contains("sensitive document"));
    assert_eq!(
        read["mask_certificate"]["decisions"],
        json!([{
            "column": "BODY", "oracle_type": "CLOB", "action": "tokenize",
            "source": "rule", "rule_index": 0, "rule_tag": "document.body",
            "salt_id": "document-salt",
        }])
    );
    let records = sink.records();
    let completed = records.last().expect("completed audit");
    assert_eq!(completed.outcome, AuditOutcome::Succeeded);
    assert_eq!(
        read["mask_certificate"]["audit_entry_hash"],
        json!(completed.entry_hash)
    );
    assert_eq!(
        read["mask_certificate"]["decisions"],
        serde_json::to_value(
            completed
                .result_masking
                .as_ref()
                .expect("signed masking decision")
        )
        .expect("serialize audit certificate")["decisions"]
    );
}

#[test]
fn masked_arrow_read_contains_only_audit_bound_masked_values() {
    let (auditor, sink) = auditor_with_sink();
    let dispatcher =
        dispatcher_with(ddl_level(), auditor).with_result_masking_policy(Some(mask_all_policy()));

    let out = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT owner, object_name FROM all_objects",
                "format": "arrow"
            }),
        )
        .expect("masked Arrow read dispatches");

    assert!(out.get("rows").is_none(), "Arrow omits JSON rows");
    let decoded_rows = decode_arrow_json_rows(&out);
    assert!(
        !Value::Array(decoded_rows.clone())
            .to_string()
            .contains("EMPLOYEES"),
        "the Arrow payload must not recover a pre-mask value: {decoded_rows:?}"
    );
    assert!(
        decoded_rows
            .iter()
            .all(|row| row.as_object().is_some_and(|row| {
                row.values()
                    .all(|value| value == &json!(oraclemcp_db::MASKED_RESULT_VALUE))
            })),
        "every masked output column stays masked after Arrow decode: {decoded_rows:?}"
    );
    let certificate = out["mask_certificate"]
        .as_object()
        .expect("masked Arrow response retains its audit certificate");
    let audit_entry_hash = certificate["audit_entry_hash"]
        .as_str()
        .expect("certificate remains audit-bound");
    let records = sink.records();
    assert_eq!(
        records.len(),
        2,
        "read audit has pending and succeeded records"
    );
    assert_eq!(records[1].entry_hash, audit_entry_hash);
    assert!(
        records[1].result_masking.is_some(),
        "audit record binds the same masking decision before Arrow egress"
    );
}

#[test]
fn masked_read_fails_closed_when_audit_append_fails() {
    let dispatcher = dispatcher_with(ddl_level(), failing_auditor())
        .with_result_masking_policy(Some(mask_all_policy()));

    let err = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT owner FROM all_objects" }),
        )
        .expect_err("masked read refuses unaudited result");

    assert!(
        err.message.contains("audit append failed"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn masked_read_fails_closed_without_audit_sink() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        ddl_level(),
    )
    .with_result_masking_policy(Some(mask_all_policy()));

    let err = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT owner FROM all_objects" }),
        )
        .expect_err("masked read requires audit binding");

    assert!(
        err.message.contains("no audit sink is configured"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn masked_streaming_query_is_refused_until_certificates_can_precede_rows() {
    let (auditor, _sink) = auditor_with_sink();
    let dispatcher =
        dispatcher_with(ddl_level(), auditor).with_result_masking_policy(Some(mask_all_policy()));

    let err = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT owner FROM all_objects", "streaming": true }),
        )
        .expect_err("masked streaming is refused");

    assert!(
        err.message.contains("streaming masked query results"),
        "unexpected error: {err:?}"
    );
}

#[test]
fn masked_diff_carries_before_after_audit_bound_certificates() {
    let (auditor, sink) = auditor_with_sink();
    let dispatcher =
        dispatcher_with(ddl_level(), auditor).with_result_masking_policy(Some(mask_all_policy()));

    let out = dispatcher
        .dispatch(
            "oracle_diff",
            json!({
                "sql": "SELECT owner FROM all_objects",
                "scn_a": 1,
                "scn_b": 2,
                "key": ["OWNER"]
            }),
        )
        .expect("masked diff dispatches");

    let certificates = out["mask_certificates"]
        .as_object()
        .expect("masked diff carries before/after certificates");
    let before_hash = certificates["before"]["audit_entry_hash"]
        .as_str()
        .expect("before cert audit hash");
    let after_hash = certificates["after"]["audit_entry_hash"]
        .as_str()
        .expect("after cert audit hash");
    assert_ne!(before_hash, after_hash);

    let records = sink.records();
    assert_eq!(records.len(), 2, "diff binds both flashback pages");
    assert_eq!(records[0].tool, "oracle_diff");
    assert_eq!(records[1].tool, "oracle_diff");
    assert_eq!(before_hash, records[0].entry_hash);
    assert_eq!(after_hash, records[1].entry_hash);
    assert!(records.iter().all(AuditRecord::hash_is_valid));
    assert!(records.iter().all(|record| record.result_masking.is_some()));
}

#[test]
fn broker_session_subject_binds_elevation_grants_without_http_context() {
    let (auditor, sink) = auditor_with_sink();
    let a = dispatcher_with(escalatable_read_only(), auditor.clone())
        .with_default_audit_subject(AuditSubject::new("stdio-broker", "uid:1000:session:a"));
    let b = dispatcher_with(escalatable_read_only(), auditor)
        .with_default_audit_subject(AuditSubject::new("stdio-broker", "uid:1000:session:b"));
    let preview = a
        .dispatch(
            "oracle_set_session_level",
            json!({"level":"READ_WRITE", "ttl_seconds":60}),
        )
        .unwrap();
    let token = preview["confirmation"]["confirm"].as_str().unwrap();
    let args = json!({"level":"READ_WRITE", "ttl_seconds":60, "execute":true, "confirm":token});
    let theft = b
        .dispatch("oracle_set_session_level", args.clone())
        .unwrap_err();
    assert_eq!(theft.error_class, ErrorClass::ChallengeRequired);
    let status = b
        .dispatch("oracle_set_session_level", json!({"action":"status"}))
        .unwrap();
    assert_eq!(status["session"]["current_level"], "READ_ONLY");
    let applied = a.dispatch("oracle_set_session_level", args).unwrap();
    assert_eq!(applied["session"]["current_level"], "READ_WRITE");
    assert!(
        sink.records()
            .iter()
            .any(|record| record.subject.stable_id == "uid:1000:session:a"
                && record.outcome == AuditOutcome::Succeeded)
    );
}

#[test]
fn broker_confirmation_intents_are_distinct_across_sessions_and_generations() {
    let log = write_intent_log("broker-confirmation-identities");
    let cases = [
        (
            ExecGrantBinding::new("session-a", "lane-a", "subject-a", 1),
            "ALTER TABLE A ADD N NUMBER",
        ),
        (
            ExecGrantBinding::new("session-b", "lane-b", "subject-b", 1),
            "ALTER TABLE B ADD N NUMBER",
        ),
        (
            ExecGrantBinding::new("session-a", "lane-a", "subject-a", 2),
            "ALTER TABLE A ADD M NUMBER",
        ),
    ];
    let mut raw_ids = Vec::new();
    let mut intent_ids = Vec::new();
    for (binding, sql) in cases {
        let grants = ExecGrantStore::new();
        let impact = unit_approval_binding(
            sql,
            ImpactGenerations {
                profile: binding.generation,
                lane: binding.generation,
            },
        );
        let material = oraclemcp_guard::GrantMaterial::new(sql, &impact).unwrap();
        let approval = DecisiveApproval::check(
            &material,
            &impact,
            &ActionKind::ExecuteDdlAdmin,
            DecisiveMatrixContext {
                dml_rows_supported: false,
                has_ddl_event: true,
                ..Default::default()
            },
        )
        .unwrap();
        let confirm = issue_confirmation_grant(
            &grants,
            &binding,
            Some("shared"),
            &approval,
            OperatingLevel::Ddl,
        );
        raw_ids.push(
            verify_execute_grant_reference(&confirm, &binding, Some("shared"), OperatingLevel::Ddl)
                .unwrap()
                .raw_id,
        );
        let key = consume_confirmation_grant(ConfirmationGrantRequest {
            approval: &approval,
            required_level: OperatingLevel::Ddl,
            active_profile: Some("shared"),
            grants: &grants,
            binding: &binding,
            confirm: Some(&confirm),
            challenge_message: "test confirmation required",
            suggested_tool: "oracle_preview_sql",
            next_step: "preview again",
        })
        .unwrap();
        let intent = WriteIntent::new(WriteIntentDetails {
            idempotency_key_material: &key.confirmation,
            subject: &binding.subject_id,
            active_profile: Some("shared"),
            tool: "oracle_execute",
            sql,
            required_level: OperatingLevel::Ddl,
            binding: &binding,
        });
        let id = log
            .append_pending(intent)
            .expect("different sessions/generations must not alias one durable intent");
        assert!(!intent_ids.contains(&id));
        intent_ids.push(id);
    }
    assert!(
        raw_ids.iter().all(|id| id == &raw_ids[0]),
        "the regression must exercise equal process/counter IDs from separate stores"
    );
    assert_eq!(log.unresolved().unwrap().len(), 3);
}

#[test]
fn session_level_escalation_is_audited() {
    let (auditor, sink) = auditor_with_sink();
    let dispatcher = dispatcher_with(escalatable_read_only(), auditor);
    // A preview mints the single-use confirmation grant; apply escalates.
    let preview = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
        )
        .expect("preview elevation");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm grant");
    let out = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({
                "level": "READ_WRITE",
                "ttl_seconds": 60,
                "execute": true,
                "confirm": confirm,
            }),
        )
        .expect("escalation dispatches");
    assert_eq!(out["changed"], json!(true), "escalation applied");

    let recs = sink.records();
    assert_eq!(recs.len(), 1, "a level increase logs exactly one record");
    assert_eq!(recs[0].tool, "oracle_set_session_level");
    assert_eq!(recs[0].outcome, AuditOutcome::Succeeded);
    assert!(recs[0].signature.is_some(), "escalation record is signed");
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn compile_object_execute_is_audited_pending_then_signed_outcome() {
    let (dispatcher, calls) = engine_free_source_dispatcher();
    let (auditor, sink) = auditor_with_sink();
    let dispatcher = dispatcher.with_auditor(auditor);
    assert_engine_free_compile_requests(
        &dispatcher,
        &calls,
        "oracle_compile_object",
        json!({"object_type":"PACKAGE","name":"EMP_API","plscope":true,"warnings":true}),
    );
    assert!(
        sink.records()
            .iter()
            .all(|record| record.outcome != AuditOutcome::Pending),
        "unproven source must not start a write audit"
    );
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn compile_object_execute_is_audited_pending_then_signed_outcome() {
    let (auditor, sink) = auditor_with_sink();
    let state = Arc::new(ExecState::default());
    let dispatcher = dispatcher_with_conn(
        Box::new(ExecRecordingMock::new(state.clone())),
        ddl_level(),
        auditor,
    );
    let preview = dispatcher
        .dispatch(
            "oracle_compile_object",
            json!({ "object_type": "PACKAGE", "name": "EMP_API" }),
        )
        .expect("compile preview");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm grant");

    let out = dispatcher
        .dispatch(
            "oracle_compile_object",
            json!({
                "object_type": "PACKAGE",
                "name": "EMP_API",
                "execute": true,
                "confirm": confirm,
            }),
        )
        .expect("compile executes");
    assert_eq!(out["compiled"], json!(true));

    let recs = sink.records();
    assert_eq!(recs.len(), 2, "compile logs Pending then outcome");
    assert_eq!(recs[0].tool, "oracle_compile_object");
    assert_eq!(recs[0].outcome, AuditOutcome::Pending);
    assert_eq!(recs[1].outcome, AuditOutcome::Succeeded);
    assert_eq!(recs[1].prev_hash, recs[0].entry_hash);
    assert!(recs[0].signature.is_some());
    assert_eq!(recs[0].sql_preview, "<sql text redacted; see sql_sha256>");
    assert!(recs[0].sql_sha256.starts_with("sha256:"));
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn definite_compile_failure_has_no_prior_session_effect_and_resolves_intent() {
    let (dispatcher, calls) = engine_free_source_dispatcher();
    let (auditor, sink) = auditor_with_sink();
    let dispatcher = dispatcher.with_auditor(auditor);
    let intents = write_intent_log("engine-free-compile-refusal");
    let dispatcher = dispatcher.with_write_intent_log(Arc::clone(&intents));
    assert_engine_free_compile_requests(
        &dispatcher,
        &calls,
        "oracle_compile_object",
        json!({"object_type":"PACKAGE","name":"EMP_API","plscope":true,"warnings":true}),
    );
    assert!(
        sink.records()
            .iter()
            .all(|record| record.outcome != AuditOutcome::Pending),
        "unproven source must not start a write audit"
    );
    assert!(intents.unresolved().expect("intent snapshot").is_empty());
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn definite_compile_failure_has_no_prior_session_effect_and_resolves_intent() {
    let (auditor, sink) = auditor_with_sink();
    let state = Arc::new(ExecState::default());
    *state.execute_error.lock().expect("execute error mutex") = Some(DbError::Execute(
        "ORA-04043: object APP.EMP_API does not exist".to_owned(),
    ));
    let intents = write_intent_log("qa110-definite-compile-failure");
    let dispatcher = dispatcher_with_conn(
        Box::new(ExecRecordingMock::new(state.clone())),
        ddl_level(),
        auditor,
    )
    .with_write_intent_log(intents.clone());
    let preview = dispatcher
        .dispatch(
            "oracle_compile_object",
            json!({
                "object_type": "PACKAGE",
                "name": "EMP_API",
                "plscope": true,
                "warnings": true
            }),
        )
        .expect("compile preview");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm grant");

    let error = dispatcher
        .dispatch(
            "oracle_compile_object",
            json!({
                "object_type": "PACKAGE",
                "name": "EMP_API",
                "plscope": true,
                "warnings": true,
                "execute": true,
                "confirm": confirm,
            }),
        )
        .expect_err("definite compile failure surfaces");
    assert_eq!(error.error_class, ErrorClass::ObjectNotFound);

    let executed = state.executed.lock().expect("exec mutex");
    assert_eq!(executed.len(), 1, "compile performs one database effect");
    assert_eq!(
        executed[0].0,
        "ALTER PACKAGE APP.EMP_API COMPILE PLSQL_WARNINGS = 'ENABLE:ALL' PLSCOPE_SETTINGS = 'IDENTIFIERS:ALL, STATEMENTS:ALL' REUSE SETTINGS"
    );
    assert!(!executed[0].0.contains("ALTER SESSION"));
    drop(executed);

    let recs = sink.records();
    assert_eq!(recs.len(), 2, "compile logs Pending then Failed");
    assert_eq!(recs[0].outcome, AuditOutcome::Pending);
    assert_eq!(recs[1].outcome, AuditOutcome::Failed);
    assert_eq!(recs[1].prev_hash, recs[0].entry_hash);
    let failure = recs[1]
        .failure
        .as_ref()
        .expect("failed tool audit records the typed cause");
    assert_eq!(failure.error_class(), "OBJECT_NOT_FOUND");
    assert_eq!(failure.ora_code(), Some(4043));
    let verify_key = SigningKey::new("test-key", b"0123456789abcdef0123456789abcdef".to_vec())
        .expect("verification key matches the test auditor");
    assert_eq!(
        verify_records(&recs, &[verify_key]),
        VerifyOutcome::Ok { records: 2 }
    );
    assert!(
        intents.unresolved().expect("intent snapshot").is_empty(),
        "a definite one-statement failure is safe to resolve"
    );
    let ledger = std::fs::read_to_string(intents.path().expect("intent path"))
        .expect("intent ledger is readable");
    assert!(ledger.contains("\"outcome\":\"FAILED\""), "{ledger}");
    assert!(
        dispatcher
            .connection_quarantine()
            .expect("quarantine lock")
            .is_none(),
        "a definite failure with no earlier session effect remains reusable"
    );
    dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("connection remains usable after the definite failure");
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn patch_source_execute_is_audited_pending_then_signed_outcome() {
    let (dispatcher, calls) = engine_free_source_dispatcher();
    let (auditor, sink) = auditor_with_sink();
    let dispatcher = dispatcher.with_auditor(auditor);
    assert_engine_free_compile_requests(
        &dispatcher,
        &calls,
        "oracle_patch_source",
        json!({"owner":"APP","name":"EMP_API","object_type":"PACKAGE_BODY","old_text":"NULL","new_text":"NULL /* patched */"}),
    );
    assert!(
        sink.records()
            .iter()
            .all(|record| record.outcome != AuditOutcome::Pending),
        "unproven source must not start a write audit"
    );
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn patch_source_execute_is_audited_pending_then_signed_outcome() {
    let (auditor, sink) = auditor_with_sink();
    let state = Arc::new(ExecState::default());
    let dispatcher = dispatcher_with_conn(
        Box::new(ExecRecordingMock::new(state.clone())),
        ddl_level(),
        auditor,
    );
    let preview_args = json!({
        "owner": "APP",
        "name": "EMP_API",
        "object_type": "PACKAGE_BODY",
        "old_text": "NULL",
        "new_text": "NULL /* patched */",
    });
    let preview = dispatcher
        .dispatch("oracle_patch_source", preview_args.clone())
        .expect("patch preview");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm grant")
        .to_owned();
    let mut execute_args = preview_args;
    execute_args["execute"] = json!(true);
    execute_args["confirm"] = json!(confirm);

    let out = dispatcher
        .dispatch("oracle_patch_source", execute_args)
        .expect("patch executes");
    assert_eq!(out["applied"], json!(true));

    let recs = sink.records();
    assert_eq!(recs.len(), 2, "patch logs Pending then outcome");
    assert_eq!(recs[0].tool, "oracle_patch_source");
    assert_eq!(recs[0].outcome, AuditOutcome::Pending);
    assert_eq!(recs[1].outcome, AuditOutcome::Succeeded);
    assert_eq!(recs[1].prev_hash, recs[0].entry_hash);
    assert!(recs[0].signature.is_some());
    assert_eq!(recs[0].sql_preview, "<sql text redacted; see sql_sha256>");
    assert!(recs[0].sql_sha256.starts_with("sha256:"));
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn audit_write_failure_refuses_compile_before_db_execute() {
    let (dispatcher, calls) = engine_free_source_dispatcher();
    let dispatcher = dispatcher.with_auditor(failing_auditor());
    assert_engine_free_compile_requests(
        &dispatcher,
        &calls,
        "oracle_compile_object",
        json!({"object_type":"PACKAGE","name":"EMP_API","plscope":true,"warnings":true}),
    );
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn audit_write_failure_refuses_compile_before_db_execute() {
    let state = Arc::new(ExecState::default());
    let dispatcher = dispatcher_with_conn(
        Box::new(ExecRecordingMock::new(state.clone())),
        ddl_level(),
        failing_auditor(),
    );
    let preview = dispatcher
        .dispatch(
            "oracle_compile_object",
            json!({ "object_type": "PACKAGE", "name": "EMP_API" }),
        )
        .expect("compile preview");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm grant");

    let err = dispatcher
        .dispatch(
            "oracle_compile_object",
            json!({
                "object_type": "PACKAGE",
                "name": "EMP_API",
                "execute": true,
                "confirm": confirm,
            }),
        )
        .expect_err("audit failure refuses compile");
    assert_eq!(err.error_class, ErrorClass::Internal);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn audit_write_failure_refuses_patch_before_db_execute() {
    let (dispatcher, calls) = engine_free_source_dispatcher();
    let dispatcher = dispatcher.with_auditor(failing_auditor());
    assert_engine_free_compile_requests(
        &dispatcher,
        &calls,
        "oracle_patch_source",
        json!({"owner":"APP","name":"EMP_API","object_type":"PACKAGE_BODY","old_text":"NULL","new_text":"NULL /* patched */"}),
    );
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn audit_write_failure_refuses_patch_before_db_execute() {
    let state = Arc::new(ExecState::default());
    let dispatcher = dispatcher_with_conn(
        Box::new(ExecRecordingMock::new(state.clone())),
        ddl_level(),
        failing_auditor(),
    );
    let preview_args = json!({
        "owner": "APP",
        "name": "EMP_API",
        "object_type": "PACKAGE_BODY",
        "old_text": "NULL",
        "new_text": "NULL /* patched */",
    });
    let preview = dispatcher
        .dispatch("oracle_patch_source", preview_args.clone())
        .expect("patch preview");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm grant")
        .to_owned();
    let mut execute_args = preview_args;
    execute_args["execute"] = json!(true);
    execute_args["confirm"] = json!(confirm);

    let err = dispatcher
        .dispatch("oracle_patch_source", execute_args)
        .expect_err("audit failure refuses patch");
    assert_eq!(err.error_class, ErrorClass::Internal);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
}

#[test]
fn guard_refusals_are_signed_redacted_and_bound_to_transport_identity() {
    let (auditor, sink) = auditor_with_sink();
    let calls = Arc::new(AtomicUsize::new(0));
    let dispatcher = dispatcher_with_conn(
        Box::new(ZeroCallOracleConnection {
            calls: calls.clone(),
        }),
        escalatable_read_only(),
        auditor.clone(),
    );
    let other_tools = dispatcher_with(escalatable_read_only(), auditor);
    let context = DispatchContext::default()
        .with_principal_key("oauth:synthetic-principal")
        .with_http_session_id("synthetic-session");
    let cases = [
        (
            "oracle_query",
            "sql",
            "DELETE FROM refusal_target WHERE secret = 'synthetic-literal-secret'",
            ErrorClass::OperatingLevelTooLow,
        ),
        (
            "oracle_query",
            "sql",
            "BEGIN EXECUTE IMMEDIATE 'DELETE FROM refusal_target'; END;",
            ErrorClass::ForbiddenStatement,
        ),
        (
            "oracle_query",
            "sql",
            "SELECT 'unterminated-synthetic-secret",
            ErrorClass::ForbiddenStatement,
        ),
        (
            "oracle_explain_plan",
            "sql",
            "DELETE FROM refusal_target",
            ErrorClass::OperatingLevelTooLow,
        ),
        (
            "oracle_execute",
            "sql",
            "BEGIN EXECUTE IMMEDIATE 'DELETE FROM refusal_target'; END;",
            ErrorClass::ForbiddenStatement,
        ),
        (
            "deploy_ddl",
            "ddl",
            "SELECT 'unterminated-synthetic-secret",
            ErrorClass::ForbiddenStatement,
        ),
        (
            "deploy_ddl",
            "source_code",
            "SELECT 'unterminated-synthetic-secret",
            ErrorClass::ForbiddenStatement,
        ),
    ];
    for (tool, sql_arg, sql, expected_class) in cases {
        let mut args = json!({sql_arg:sql});
        if tool == "oracle_query" {
            args["binds"] = json!(["synthetic-bind-secret"]);
        }
        let case_dispatcher = if tool == "oracle_query" {
            &dispatcher
        } else {
            &other_tools
        };
        let error = case_dispatcher
            .dispatch_with_context(tool, args, context)
            .expect_err("guard refuses before database I/O");
        assert_eq!(error.error_class, expected_class);
        if tool == "oracle_query" {
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "query refusals do not reach Oracle"
            );
        }
        let records = sink.records();
        let record = records.last().expect("guard refusal reaches signed audit");
        assert_eq!(record.tool, tool);
        assert_eq!(record.decision, AuditDecision::Blocked);
        assert_eq!(record.outcome, AuditOutcome::Failed);
        assert_eq!(
            record.sql_sha256,
            "sha256:".to_owned()
                + &Sha256::digest(sql.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
        );
        assert_eq!(record.subject.kind, "oauth");
        assert_eq!(record.subject.stable_id, "synthetic-principal");
        let cause = record.failure.as_ref().expect("typed refusal cause");
        assert_eq!(
            serde_json::to_value(expected_class).unwrap(),
            cause.error_class()
        );
        assert_eq!(
            cause.reason_category(),
            error
                .structured_reason
                .as_ref()
                .map(|r| serde_json::to_value(r.category).unwrap())
                .as_ref()
                .and_then(Value::as_str)
        );
        assert!(
            record.db_evidence.is_none(),
            "guard refusal never probes Oracle for evidence"
        );
        let encoded = serde_json::to_string(record).unwrap();
        assert!(!encoded.contains("synthetic-literal-secret"));
        assert!(!encoded.contains("synthetic-bind-secret"));
        assert!(!encoded.contains("unterminated-synthetic-secret"));
        assert_eq!(record.sql_preview, oraclemcp_audit::REDACTED_SQL_PREVIEW);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let records = sink.records();
    assert_eq!(
        records.len(),
        cases.len(),
        "exactly one record per refused statement"
    );
    let key = SigningKey::new("test-key", b"0123456789abcdef0123456789abcdef".to_vec()).unwrap();
    assert_eq!(
        verify_records(&records, &[key]),
        VerifyOutcome::Ok {
            records: cases.len()
        }
    );
}

// Unit boundary: schema metadata and generated-read cleanup rollbacks are
// counted separately. Diagnostic queries, PLAN_TABLE writes and commits are
// counted and refused. Deadline settings are local configuration.
struct PolicyRefusalNoSqlConnection {
    calls: Arc<AtomicUsize>,
    rollbacks: Arc<AtomicUsize>,
    describes: Arc<AtomicUsize>,
}

impl PolicyRefusalNoSqlConnection {
    #[track_caller]
    fn unexpected_sql<T>(&self) -> Result<T, DbError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(DbError::Internal(format!(
            "policy refusal reached an Oracle command at {}",
            std::panic::Location::caller()
        )))
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for PolicyRefusalNoSqlConnection {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        self.unexpected_sql()
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        self.unexpected_sql()
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.describes.fetch_add(1, Ordering::SeqCst);
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        _sql: &str,
        _binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.unexpected_sql()
    }
    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        self.unexpected_sql()
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        self.unexpected_sql()
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        self.rollbacks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn call_timeout(&self) -> Result<Option<Duration>, DbError> {
        Ok(None)
    }
    fn set_call_timeout(&self, _timeout: Option<Duration>) -> Result<(), DbError> {
        Ok(())
    }
    fn request_deadline(&self, _cx: &Cx) -> Result<Option<asupersync::Time>, DbError> {
        Ok(None)
    }
    fn set_request_deadline(
        &self,
        _cx: &Cx,
        _deadline: Option<asupersync::Time>,
    ) -> Result<(), DbError> {
        Ok(())
    }
}

#[test]
fn policy_refusals_are_signed_once_redacted_and_never_execute() {
    let (auditor, sink) = auditor_with_sink();
    let calls = Arc::new(AtomicUsize::new(0));
    let rollbacks = Arc::new(AtomicUsize::new(0));
    let describes = Arc::new(AtomicUsize::new(0));
    let dispatcher = dispatcher_with_conn(
        Box::new(PolicyRefusalNoSqlConnection {
            calls: calls.clone(),
            rollbacks: rollbacks.clone(),
            describes: describes.clone(),
        }),
        read_write_level(),
        auditor,
    );
    // Policy still refuses an elevated session. No read-only backstop needs
    // to be armed and no diagnostic statement or PLAN_TABLE write can run.
    let context = DispatchContext::default()
        .with_principal_key("oauth:synthetic-policy-principal")
        .with_http_session_id("synthetic-policy-session");
    let cases = [
        ("oracle_top_queries", json!({"historical": true})),
        ("oracle_plan_timeline", json!({"sql_id": "0000000000000"})),
        (
            "oracle_explain_plan",
            json!({
                "sql": "SELECT 'synthetic-policy-literal-secret' FROM dual",
                "allow_plan_table_write": false,
            }),
        ),
    ];
    for (index, (tool, args)) in cases.into_iter().enumerate() {
        let error = dispatcher
            .dispatch_with_context(tool, args.clone(), context)
            .expect_err("explicit policy refuses before Oracle I/O");
        assert_eq!(error.error_class, ErrorClass::PolicyDenied, "{error:?}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "policy refusal never queries, executes or commits"
        );
        let records = sink.records();
        assert_eq!(
            records.len(),
            index + 1,
            "exactly one signed record per policy refusal"
        );
        let record = records.last().unwrap();
        assert_eq!(record.tool, tool);
        assert_eq!(record.decision, AuditDecision::Blocked);
        assert_eq!(record.outcome, AuditOutcome::Failed);
        assert_eq!(
            record.failure.as_ref().unwrap().error_class(),
            "POLICY_DENIED"
        );
        assert_eq!(record.subject.kind, "oauth");
        assert_eq!(record.subject.stable_id, "synthetic-policy-principal");
        let material = args
            .get("sql")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| json!(["oraclemcp:statement-input:v1", tool, args]).to_string());
        let fingerprint = Sha256::digest(material.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_eq!(record.sql_sha256, format!("sha256:{fingerprint}"));
        assert_eq!(record.sql_preview, oraclemcp_audit::REDACTED_SQL_PREVIEW);
        assert!(record.db_evidence.is_none());
        assert!(
            !serde_json::to_string(record)
                .unwrap()
                .contains("synthetic-policy-literal-secret")
        );
    }
    let key = SigningKey::new("test-key", b"0123456789abcdef0123456789abcdef".to_vec()).unwrap();
    assert_eq!(
        rollbacks.load(Ordering::SeqCst),
        0,
        "the elevated policy-refusal cases do not alter a transaction"
    );
    assert_eq!(
        describes.load(Ordering::SeqCst),
        2,
        "only the two pre-existing metadata observations occur"
    );
    assert_eq!(
        verify_records(&sink.records(), &[key]),
        VerifyOutcome::Ok { records: 3 }
    );
}

#[test]
fn policy_refusal_fingerprint_binds_diagnostics_but_excludes_auth_and_binds() {
    let (auditor, sink) = auditor_with_sink();
    let dispatcher = dispatcher_with(escalatable_read_only(), auditor);
    let refusal = Err(ErrorEnvelope::new(
        ErrorClass::PolicyDenied,
        "synthetic-message-secret",
    ));
    for args in [
        json!({"sql_id":"0000000000000", "auth":"synthetic-auth-one", "binds":["synthetic-bind-one"]}),
        json!({"sql_id":"0000000000000", "auth":"synthetic-auth-two", "binds":["synthetic-bind-two"]}),
        json!({"sql_id":"0000000000001", "auth":"synthetic-auth-one", "binds":["synthetic-bind-one"]}),
    ] {
        dispatcher.append_guard_refusal_from_result(
            DispatchContext::default(),
            "oracle_plan_timeline",
            &args,
            &refusal,
        );
    }
    let records = sink.records();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].sql_sha256, records[1].sql_sha256);
    assert_ne!(records[0].sql_sha256, records[2].sql_sha256);
    let encoded = serde_json::to_string(&records).unwrap();
    for secret in [
        "synthetic-auth-one",
        "synthetic-auth-two",
        "synthetic-bind-one",
        "synthetic-bind-two",
        "synthetic-message-secret",
    ] {
        assert!(!encoded.contains(secret));
    }
}

#[test]
fn policy_refusal_sink_failure_preserves_the_refusal_and_zero_execution() {
    let calls = Arc::new(AtomicUsize::new(0));
    let rollbacks = Arc::new(AtomicUsize::new(0));
    let describes = Arc::new(AtomicUsize::new(0));
    let dispatcher = dispatcher_with_conn(
        Box::new(PolicyRefusalNoSqlConnection {
            calls: calls.clone(),
            rollbacks: rollbacks.clone(),
            describes: describes.clone(),
        }),
        read_write_level(),
        failing_auditor(),
    );
    for (tool, args) in [
        ("oracle_top_queries", json!({"historical":true})),
        ("oracle_plan_timeline", json!({"sql_id":"0000000000000"})),
        (
            "oracle_explain_plan",
            json!({"sql":"SELECT 1 FROM dual", "allow_plan_table_write":false}),
        ),
    ] {
        let error = dispatcher.dispatch(tool, args).unwrap_err();
        assert_eq!(error.error_class, ErrorClass::PolicyDenied, "{error:?}");
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    assert_eq!(rollbacks.load(Ordering::SeqCst), 0);
    assert_eq!(describes.load(Ordering::SeqCst), 2);
}

#[test]
fn guard_refusal_sink_failure_never_changes_the_guard_decision() {
    let dispatcher = dispatcher_with(escalatable_read_only(), failing_auditor());
    let error = dispatcher
        .dispatch("oracle_query", json!({"sql":"DELETE FROM refusal_target"}))
        .expect_err("failed audit append cannot admit SQL");
    assert_eq!(error.error_class, ErrorClass::OperatingLevelTooLow);
}

#[test]
fn successful_read_does_not_append_a_refusal_record() {
    let (auditor, sink) = auditor_with_sink();
    let dispatcher = dispatcher_with(escalatable_read_only(), auditor);
    let response = dispatcher
        .dispatch("oracle_query", json!({"sql":"SELECT 1 FROM dual"}))
        .unwrap();
    let records = sink.records();
    assert!(records.iter().all(|r| r.decision != AuditDecision::Blocked));
    // Reads already have their own signed provenance. The refusal observer
    // must add no further append to that existing path.
    dispatcher.append_guard_refusal_from_result(
        DispatchContext::default(),
        "oracle_query",
        &json!({"sql":"SELECT 1 FROM dual"}),
        &Ok(response),
    );
    assert_eq!(sink.records().len(), records.len());
}

#[test]
fn token_only_guard_refusal_retains_the_previewed_statement_fingerprint() {
    let (auditor, sink) = auditor_with_sink();
    let dispatcher = dispatcher_with(read_write_level(), auditor);
    let sql = "UPDATE refusal_target SET secret = 'synthetic-token-secret' WHERE id = 1";
    let preview = dispatcher
        .dispatch("preview_sql", json!({"sql": sql}))
        .unwrap();
    let token = preview["execute_confirmation"]["confirm"].as_str().unwrap();
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let mut state = dispatcher.state.lock(&cx).await.unwrap();
            state
                .level
                .set_current_level(OperatingLevel::ReadOnly)
                .unwrap();
        });
    let error = dispatcher
        .dispatch("execute_approved", json!({"token": token}))
        .unwrap_err();
    assert_eq!(error.error_class, ErrorClass::OperatingLevelTooLow);
    let records = sink.records();
    let blocked: Vec<_> = records
        .iter()
        .filter(|r| r.decision == AuditDecision::Blocked)
        .collect();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].tool, "execute_approved");
    let fingerprint = Sha256::digest(sql.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(blocked[0].sql_sha256, format!("sha256:{fingerprint}"));
    let encoded = serde_json::to_string(&records).unwrap();
    assert!(!encoded.contains("synthetic-token-secret"));
    assert!(!encoded.contains(token));
}

#[test]
fn witness_with_incomplete_mutation_catalog_refuses_before_savepoint() {
    let (auditor, sink) = auditor_with_sink();
    let state = Arc::new(ExecState::default());
    state
        .mutation_catalog_unreadable
        .store(true, Ordering::SeqCst);
    let dispatcher = dispatcher_with_conn(
        Box::new(ExecRecordingMock::new(state.clone())),
        read_write_level(),
        auditor,
    );
    let response = dispatcher
        .dispatch(
            "oracle_preview_dml",
            json!({
                "sql":"UPDATE refusal_target SET secret = secret WHERE id = 1",
                "witness":"SELECT secret FROM refusal_target WHERE id = 1",
            }),
        )
        .expect("incomplete mutation catalog returns a typed sandbox refusal");
    assert_eq!(
        response["sandbox"],
        json!({"status":"not_applicable","reason":"untrusted_triggers"})
    );
    assert_eq!(response["previewed"], false);
    assert!(
        response.get("rows_affected").is_none(),
        "unknown rows are not zero"
    );
    assert!(
        state.executed.lock().unwrap().is_empty(),
        "no savepoint or candidate DML"
    );
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
    let queried = state.queried.lock().unwrap();
    assert!(
        queried
            .iter()
            .any(|sql| sql == CatalogQueryId::MutationTriggers.spec().sql)
    );
    assert!(
        queried
            .iter()
            .all(|sql| CatalogQueryId::ALL.iter().any(|id| sql == id.spec().sql)),
        "the witness cannot run after failed mutation proof"
    );
    assert!(
        sink.records()
            .iter()
            .all(|record| record.outcome != AuditOutcome::Pending),
        "no candidate execution begins"
    );
}

#[test]
fn witness_guard_refusal_fingerprints_the_witness_once() {
    let (auditor, sink) = auditor_with_sink();
    let state = Arc::new(ExecState::default());
    let dispatcher = dispatcher_with_conn(
        Box::new(ExecRecordingMock::new(state.clone())),
        read_write_level(),
        auditor,
    );
    let dml = "UPDATE refusal_target SET secret = secret WHERE id = 1";
    let witness = "DELETE FROM refusal_target WHERE secret = 'synthetic-witness-secret'";
    let error = dispatcher
        .dispatch(
            "oracle_preview_dml",
            json!({
                "sql": dml, "witness": witness, "witness_binds": ["synthetic-bind-secret"]
            }),
        )
        .unwrap_err();
    assert_eq!(error.error_class, ErrorClass::OperatingLevelTooLow);
    assert!(
        state.executed.lock().unwrap().is_empty(),
        "the refused witness prevents the savepoint and candidate DML"
    );
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
    let records = sink.records();
    let blocked: Vec<_> = records
        .iter()
        .filter(|r| r.decision == AuditDecision::Blocked)
        .collect();
    assert_eq!(
        blocked.len(),
        1,
        "one refusal, attributed to the actual witness gate"
    );
    assert_eq!(blocked[0].tool, "oracle_preview_dml");
    let fingerprint = Sha256::digest(witness.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(blocked[0].sql_sha256, format!("sha256:{fingerprint}"));
    let encoded = serde_json::to_string(&records).unwrap();
    assert!(!encoded.contains("synthetic-witness-secret"));
    assert!(!encoded.contains("synthetic-bind-secret"));
}

#[test]
fn async_and_stream_guard_refusals_append_once_per_call() {
    let (auditor, sink) = auditor_with_sink();
    let calls = Arc::new(AtomicUsize::new(0));
    let dispatcher = dispatcher_with_conn(
        Box::new(ZeroCallOracleConnection {
            calls: calls.clone(),
        }),
        escalatable_read_only(),
        auditor,
    );
    let sql = "DELETE FROM refusal_target WHERE secret = 'synthetic-stream-secret'";
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let context = DispatchContext::default()
            .with_principal_key("oauth:synthetic-principal")
            .with_http_session_id("synthetic-stream-session");
        let result = ToolDispatch::dispatch(&dispatcher, &cx, context, "oracle_query", json!({"sql": sql})).await;
        assert!(matches!(result, Outcome::Err(ref error) if error.error_class == ErrorClass::OperatingLevelTooLow));
        assert_eq!(sink.records().len(), 1);
        let (frames, _receiver) = mpsc::channel(1);
        let result = ToolDispatch::dispatch_stream(&dispatcher, &cx, context, "oracle_query", json!({"sql": sql, "streaming": true}), frames).await;
        assert!(matches!(result, Outcome::Err(ref error) if error.error_class == ErrorClass::OperatingLevelTooLow));
        assert_eq!(sink.records().len(), 2);
    });
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let records = sink.records();
    assert!(
        records.iter().all(|r| r.decision == AuditDecision::Blocked
            && r.subject.stable_id == "synthetic-principal")
    );
    assert!(
        !serde_json::to_string(&records)
            .unwrap()
            .contains("synthetic-stream-secret")
    );
    let key = SigningKey::new("test-key", b"0123456789abcdef0123456789abcdef".to_vec()).unwrap();
    assert_eq!(
        verify_records(&records, &[key]),
        VerifyOutcome::Ok { records: 2 }
    );
}

#[test]
fn structured_compile_refusal_hashes_statement_identity_without_auth_material() {
    let (auditor, sink) = auditor_with_sink();
    let state = Arc::new(ExecState::default());
    let dispatcher = dispatcher_with_conn(
        Box::new(ExecRecordingMock::new(state.clone())),
        read_write_level(),
        auditor,
    );
    for (name, confirm) in [
        ("EMP_API", "synthetic-auth-secret"),
        ("EMP_API", "synthetic-other-auth-secret"),
        ("EMP_API_2", "synthetic-auth-secret"),
    ] {
        let error = dispatcher
            .dispatch(
                "oracle_compile_object",
                json!({
                    "object_type":"PACKAGE", "name":name, "execute":true, "confirm":confirm
                }),
            )
            .unwrap_err();
        assert_eq!(error.error_class, ErrorClass::OperatingLevelTooLow);
    }
    assert!(state.executed.lock().unwrap().is_empty());
    let records = sink.records();
    let blocked: Vec<_> = records
        .iter()
        .filter(|r| r.decision == AuditDecision::Blocked)
        .collect();
    assert_eq!(
        blocked.len(),
        3,
        "structured SQL operations must also record their guard refusal"
    );
    assert_eq!(blocked[0].tool, "oracle_compile_object");
    assert!(blocked[0].sql_sha256.starts_with("sha256:"));
    assert_eq!(
        blocked[0].sql_sha256, blocked[1].sql_sha256,
        "authentication material is not fingerprinted"
    );
    assert_ne!(
        blocked[0].sql_sha256, blocked[2].sql_sha256,
        "statement identity is fingerprinted"
    );
    let input = json!(["oraclemcp:statement-input:v1", "oracle_compile_object", {"name":"EMP_API", "object_type":"PACKAGE"}]).to_string();
    let expected = Sha256::digest(input.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(blocked[0].sql_sha256, format!("sha256:{expected}"));
    assert!(
        !serde_json::to_string(&records)
            .unwrap()
            .contains("synthetic-auth-secret")
    );
    let key = SigningKey::new("test-key", b"0123456789abcdef0123456789abcdef".to_vec()).unwrap();
    assert_eq!(
        verify_records(&records, &[key]),
        VerifyOutcome::Ok {
            records: records.len()
        }
    );
}

#[test]
fn http_oauth_elevation_and_guard_refusal_sign_the_same_subject() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use oraclemcp_core::{HttpRequest, HttpTransportConfig, OAuthEnforcement, handle_http_request};

    let (auditor, sink) = auditor_with_sink();
    let dispatcher = dispatcher_with_conn(
        Box::new(ExecRecordingMock::new(Arc::new(ExecState::default()))),
        escalatable_read_only(),
        auditor,
    );
    let registry = tool_registry();
    let capabilities = oraclemcp_core::CapabilitiesReport::new(
        "test",
        registry.tools.clone(),
        OperatingLevel::ReadOnly,
        oraclemcp_core::FeatureTiers {
            live_db: true,
            engine: false,
            http_transport: true,
        },
    );
    let server =
        oraclemcp_core::OracleMcpServer::new("test", registry, capabilities, Arc::new(dispatcher));
    let issuer = "https://issuer.test";
    let resource = "http://127.0.0.1/mcp";
    let key = b"synthetic-http-test-signing-key-only";
    let config = HttpTransportConfig {
        allowed_hosts: vec!["127.0.0.1".into()],
        json_response: true,
        stateful: true,
        session_store: Some(Arc::default()),
        oauth: Some(Arc::new(OAuthEnforcement {
            config: oraclemcp_auth::ResourceServerConfig {
                resource: resource.into(),
                allowed_issuers: vec![issuer.into()],
                authorization_servers: vec![issuer.into()],
                required_scopes: vec![],
            },
            verifier: Arc::new(oraclemcp_auth::Hs256Verifier::new(key.to_vec()).unwrap()),
            metadata_url: format!("{issuer}/metadata"),
        })),
        ..Default::default()
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = json!({"iss":issuer,"aud":resource,"sub":"auditor","client_id":"test-client",
        "scope":"oracle:admin","jti":"audit-session-test","iat":now,"exp":now+300});
    let unsigned = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"at+jwt"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let bearer = format!(
        "Bearer {unsigned}.{}",
        URL_SAFE_NO_PAD.encode(oraclemcp_audit::hmac_sha256(key, unsigned.as_bytes()))
    );
    let post = |id, method, params: Value, session: Option<&str>| {
        let mut headers = vec![
            ("host", "127.0.0.1"),
            ("content-type", "application/json"),
            ("accept", "application/json, text/event-stream"),
            ("authorization", bearer.as_str()),
        ];
        if let Some(session) = session {
            headers.extend([
                ("mcp-session-id", session),
                ("mcp-protocol-version", oraclemcp_core::PROTOCOL_VERSION),
            ]);
        }
        let body = json!({"jsonrpc":"2.0","id":id,"method":method,"params":params});
        let response = handle_http_request(
            &server,
            &config,
            HttpRequest::new("POST", "/mcp", headers, body.to_string().into_bytes())
                .with_peer_loopback(true),
        );
        assert_eq!(
            response.status,
            200,
            "HTTP {method}: {}",
            String::from_utf8_lossy(&response.body)
        );
        response
    };
    let init = post(
        1,
        "initialize",
        json!({"protocolVersion":oraclemcp_core::PROTOCOL_VERSION,"capabilities":{},"clientInfo":{"name":"audit-test","version":"1"}}),
        None,
    );
    let session = init.header("mcp-session-id").unwrap();
    let call = |id, name, args| {
        let r = post(
            id,
            "tools/call",
            json!({"name":name,"arguments":args}),
            Some(session),
        );
        let body = std::str::from_utf8(&r.body).unwrap();
        let reply = body
            .lines()
            .filter_map(|line| line.strip_prefix("data: "))
            .map(|data| serde_json::from_str::<Value>(data).unwrap())
            .find(|message| message["id"] == json!(id))
            .expect("stateful HTTP response event");
        reply["result"]["structuredContent"].clone()
    };
    let preview = call(
        2,
        "oracle_set_session_level",
        json!({"level":"READ_WRITE","ttl_seconds":60}),
    );
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("elevation preview");
    let applied = call(
        3,
        "oracle_set_session_level",
        json!({"level":"READ_WRITE","ttl_seconds":60,"execute":true,"confirm":confirm}),
    );
    assert_eq!(
        applied["session"]["current_level"], "READ_WRITE",
        "{applied}"
    );
    let refused = call(
        4,
        "oracle_query",
        json!({"sql":"DELETE FROM APP.T WHERE ID=1"}),
    );
    assert_eq!(refused["isError"], true, "{refused}");
    let records = sink.records();
    let successes: Vec<_> = records
        .iter()
        .filter(|r| r.tool == "oracle_set_session_level" && r.outcome == AuditOutcome::Succeeded)
        .collect();
    let refusals: Vec<_> = records
        .iter()
        .filter(|r| r.tool == "oracle_query" && r.decision == AuditDecision::Blocked)
        .collect();
    assert_eq!(successes.len(), 1);
    assert_eq!(refusals.len(), 1);
    assert_eq!(
        refusals[0].failure.as_ref().unwrap().error_class(),
        refused["error_class"].as_str().unwrap()
    );
    assert_eq!(refusals[0].subject, successes[0].subject);
    let subject = &successes[0].subject;
    assert_eq!(subject.kind, "oauth");
    let principal = format!("iss={issuer}\nsub=auditor\nclient_id=test-client");
    assert_eq!(
        subject.stable_id,
        oraclemcp_audit::sha256_hex(principal.as_bytes())
            .strip_prefix("sha256:")
            .unwrap()
    );
    let audit_key =
        SigningKey::new("test-key", b"0123456789abcdef0123456789abcdef".to_vec()).unwrap();
    assert_eq!(
        verify_records(&records, &[audit_key]),
        VerifyOutcome::Ok {
            records: records.len()
        }
    );
}
