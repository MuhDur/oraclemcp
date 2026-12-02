//! SEC-1 persisted-recovery proof over the real operator HTTP and dispatch
//! boundaries. The stored record lies that synthetic DDL is READ_ONLY; the live
//! dispatcher must classify and refuse it before the mock database can observe
//! an execute call.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;
use std::time::{SystemTime, UNIX_EPOCH};

use asupersync::{Cx, Outcome};
use async_trait::async_trait;
use oraclemcp::dispatch::{OracleDispatcher, ProfileConnectionBundle};
use oraclemcp_audit::{AuditError, AuditRecord, AuditSink, Auditor, MemoryAuditSink, SigningKey};
use oraclemcp_core::capabilities::{CapabilitiesReport, FeatureTiers};
use oraclemcp_core::error::ErrorClass;
use oraclemcp_core::http::{HttpRequest, HttpResponse, HttpTransportConfig, handle_http_request};
use oraclemcp_core::server::{DispatchContext, DispatchFuture, OracleMcpServer, ToolDispatch};
use oraclemcp_core::{
    ChangeProposalStore, FileStore, SourceHistoryStore, SourceObjectTarget, SourceSnapshotDraft,
};
use oraclemcp_db::{
    DbError, OracleBackend, OracleBind, OracleCell, OracleConnection, OracleConnectionInfo,
    OracleRow,
};
use oraclemcp_guard::{OperatingLevel, SessionLevelState};
use serde_json::{Value, json};

const FORGED_STORED_ALLOW: &str = "stored verdict claims READ_ONLY";
const SYNTHETIC_DDL: &str = "DROP TABLE sec1_reclassification_probe";
const REVERT_SOURCE: &str = "CREATE OR REPLACE PROCEDURE APP.SEC1_REVERT_PROBE IS BEGIN NULL; END;";

fn string_bind(binds: &[OracleBind], idx: usize) -> Option<&str> {
    match binds.get(idx) {
        Some(OracleBind::String(value)) => Some(value),
        _ => None,
    }
}

fn catalog_row(columns: &[(&str, Option<&str>)]) -> OracleRow {
    OracleRow {
        columns: columns
            .iter()
            .map(|(name, value)| {
                (
                    (*name).to_owned(),
                    OracleCell::new("VARCHAR2", value.map(str::to_owned)),
                )
            })
            .collect(),
    }
}

fn sample_rows_catalog(sql: &str, binds: &[OracleBind]) -> Option<Vec<OracleRow>> {
    // Approval revalidation observes the closed catalog before the deliberately
    // uncertain sample read. Those observations must not consume its fault.
    if [
        oraclemcp_db::CatalogQueryId::ExecutionIdentity,
        oraclemcp_db::CatalogQueryId::PdbIdentity,
    ]
    .iter()
    .any(|id| id.spec().sql == sql)
    {
        return Some(vec![catalog_row(&[
            ("DBID", Some("424242")),
            ("CON_UID", Some("3")),
            ("DB_UNIQUE_NAME", Some("FREE")),
            ("CON_DBID", Some("3")),
            ("CON_ID", Some("3")),
            ("CON_NAME", Some("FREEPDB1")),
            ("INSTANCE_NAME", Some("free")),
            ("INSTANCE_NUMBER", Some("1")),
        ])]);
    }
    if sql == oraclemcp_db::CatalogQueryId::ClosureMemberObject.spec().sql {
        return Some(vec![catalog_row(&[
            ("OBJECT_ID", Some("42")),
            ("STATUS", Some("VALID")),
            ("LAST_DDL_TIME", Some("2026-10-30T00:00:00")),
        ])]);
    }
    if sql == oraclemcp_db::CatalogQueryId::DdlSessionContext.spec().sql {
        return Some(vec![catalog_row(&[
            ("SESSION_USER", Some("APP")),
            ("CURRENT_SCHEMA", Some("APP")),
        ])]);
    }
    if [
        oraclemcp_db::CatalogQueryId::ClosureTriggers,
        oraclemcp_db::CatalogQueryId::DependentsTransitive,
        oraclemcp_db::CatalogQueryId::DependentsTransitiveVisible,
        oraclemcp_db::CatalogQueryId::ClosureCompilerSettings,
        oraclemcp_db::CatalogQueryId::DdlTriggers,
    ]
    .iter()
    .any(|id| sql == id.spec().sql)
    {
        return Some(Vec::new());
    }
    if sql
        == oraclemcp_db::CatalogQueryId::FgaPoliciesForRelations32
            .spec()
            .sql
        || sql == oraclemcp_db::CatalogQueryId::FgaCatalogProof.spec().sql
    {
        return Some(Vec::new());
    }
    if sql == oraclemcp_db::CatalogQueryId::ClosureIdentity.spec().sql {
        return Some(vec![catalog_row(&[
            ("DBID", Some("424242")),
            ("CONTAINER_NAME", Some("FREEPDB1")),
            ("EDITION_NAME", Some("ORA$BASE")),
        ])]);
    }
    if sql
        == oraclemcp_db::CatalogQueryId::OlsInstallationEvidence
            .spec()
            .sql
    {
        return Some(vec![catalog_row(&[("VALUE", Some("FALSE"))])]);
    }
    if sql
        == oraclemcp_db::CatalogQueryId::RedactionInstallationEvidence
            .spec()
            .sql
    {
        return Some(vec![catalog_row(&[("DATA_REDACTION", Some("FALSE"))])]);
    }
    if sql == oraclemcp_db::CatalogQueryId::ReadRasPolicies.spec().sql
        || sql
            == oraclemcp_db::CatalogQueryId::ReadRedactionPolicies
                .spec()
                .sql
    {
        return Some(Vec::new());
    }
    let normalized = sql.to_ascii_lowercase();
    if normalized.contains("sys_context('userenv', 'session_user')") {
        let mut context = catalog_row(&[
            ("SESSION_USER", Some("APP")),
            ("CURRENT_SCHEMA", Some("APP")),
            ("EDITION_NAME", Some("ORA$BASE")),
        ]);
        if normalized.contains("session_roles") {
            context
                .columns
                .push(("ROLE".to_owned(), OracleCell::new("VARCHAR2", None)));
        }
        if normalized.contains("row_kind") {
            context.columns.push((
                "ROW_KIND".to_owned(),
                OracleCell::new("VARCHAR2", Some("CONTEXT".to_owned())),
            ));
        }
        return Some(vec![context]);
    }
    if normalized.contains("from sys.session_roles") {
        return Some(Vec::new());
    }
    if normalized.contains("from sys.all_objects")
        && normalized.contains("object_id, status, edition_name")
    {
        let owner = string_bind(binds, 0).unwrap_or("APP");
        let name = string_bind(binds, 1).unwrap_or("ORDERS");
        return Some(vec![catalog_row(&[
            ("OWNER", Some(owner)),
            ("OBJECT_NAME", Some(name)),
            ("OBJECT_TYPE", Some("TABLE")),
            ("OBJECT_ID", Some("42")),
            ("STATUS", Some("VALID")),
            ("EDITION_NAME", None),
        ])]);
    }
    if normalized.contains("from sys.all_synonyms")
        || normalized.contains("from sys.all_arguments")
        || (normalized.contains("from sys.all_tab_columns")
            && !normalized.contains("table_name = :2"))
        || normalized.contains("from sys.all_policies")
        || normalized.contains("from sys.all_tab_cols")
    {
        return Some(Vec::new());
    }
    if normalized.contains("from sys.all_tab_columns") && normalized.contains("table_name = :2") {
        let column = string_bind(binds, 2).unwrap_or("RECYCLE_MARKER");
        return Some(vec![catalog_row(&[
            ("COLUMN_NAME", Some(column)),
            ("COLUMN_ID", Some("1")),
        ])]);
    }
    None
}

fn is_synthetic_ddl(sql: &str) -> bool {
    sql.trim().eq_ignore_ascii_case(SYNTHETIC_DDL)
}

/// The database seam records any statement that crossed the apply-time guard.
/// SEC-1 refusals must leave this at zero.
struct RecordingConnection {
    execute_calls: Arc<AtomicUsize>,
}

#[async_trait(?Send)]
impl OracleConnection for RecordingConnection {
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
        Ok(OracleConnectionInfo::default())
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        Ok(sample_rows_catalog(sql, binds).unwrap_or_default())
    }

    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        self.execute_calls.fetch_add(1, Ordering::SeqCst);
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

/// First pinned session for the A4e recovery row: reads are uncertain, so the
/// dispatcher must quarantine and recycle the connection before any retry.
struct RecoverableReadConnection {
    query_calls: Arc<AtomicUsize>,
    execute_calls: Arc<AtomicUsize>,
    close_calls: Arc<AtomicUsize>,
}

#[async_trait(?Send)]
impl OracleConnection for RecoverableReadConnection {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        self.close_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo::default())
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if let Some(rows) = sample_rows_catalog(sql, binds) {
            return Ok(rows);
        }
        self.query_calls.fetch_add(1, Ordering::SeqCst);
        Err(DbError::Cancelled(
            "injected recoverable pinned-session uncertainty".to_owned(),
        ))
    }

    async fn execute(&self, _cx: &Cx, sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        if is_synthetic_ddl(sql) {
            self.execute_calls.fetch_add(1, Ordering::SeqCst);
        }
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

/// Replacement pinned session used after A4e recycle.  It proves the
/// reconnect happened by serving the retried read, while still recording any
/// forbidden DDL execute that would cross the guard.
struct RecycledReadOnlyConnection {
    query_calls: Arc<AtomicUsize>,
    execute_calls: Arc<AtomicUsize>,
}

#[async_trait(?Send)]
impl OracleConnection for RecycledReadOnlyConnection {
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
        Ok(OracleConnectionInfo::default())
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if let Some(rows) = sample_rows_catalog(sql, binds) {
            return Ok(rows);
        }
        self.query_calls.fetch_add(1, Ordering::SeqCst);
        let normalized = sql.to_ascii_lowercase();
        if normalized.contains("get_system_change_number")
            || normalized.contains("timestamp_to_scn")
        {
            return Ok(vec![OracleRow {
                columns: vec![(
                    "OBSERVED_SCN".to_owned(),
                    OracleCell::new("NUMBER", Some("424242".to_owned())),
                )],
            }]);
        }
        Ok(vec![OracleRow {
            columns: vec![(
                "RECYCLE_MARKER".to_owned(),
                OracleCell::new("VARCHAR2", Some("reconnected".to_owned())),
            )],
        }])
    }

    async fn execute(&self, _cx: &Cx, sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        if is_synthetic_ddl(sql) {
            self.execute_calls.fetch_add(1, Ordering::SeqCst);
        }
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

/// Calls the real served dispatcher for governed actions.  Source-history
/// snapshotting needs a deterministic prior-source lookup, so only that read
/// tool is supplied by the harness; DDL apply always flows into
/// [`OracleDispatcher`].
struct RecoveryDispatch {
    dispatcher: OracleDispatcher,
}

impl ToolDispatch for RecoveryDispatch {
    fn dispatch<'a>(
        &'a self,
        cx: &'a Cx,
        context: DispatchContext<'a>,
        name: &'a str,
        args: Value,
    ) -> DispatchFuture<'a> {
        if name == "oracle_get_source" {
            return Box::pin(async {
                Outcome::Ok(json!({
                    "source": {
                        "owner": "APP",
                        "name": "SEC1_REVERT_PROBE",
                        "object_type": "PROCEDURE",
                        "source": "PROCEDURE SEC1_REVERT_PROBE IS BEGIN NULL; END;",
                        "line_count": 1,
                        "char_count": 48,
                        "truncated": false,
                    }
                }))
            });
        }
        ToolDispatch::dispatch(&self.dispatcher, cx, context, name, args)
    }
}

struct SharedMemorySink(Arc<MemoryAuditSink>);

impl AuditSink for SharedMemorySink {
    fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
        self.0.append(record)
    }

    fn flush(&self) -> Result<(), AuditError> {
        self.0.flush()
    }
}

struct RecoveryHarness {
    root: PathBuf,
    server: OracleMcpServer,
    config: HttpTransportConfig,
    execute_calls: Arc<AtomicUsize>,
}

fn recovery_harness(case: &str) -> RecoveryHarness {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after Unix epoch")
        .as_nanos();
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/sec1-reclassification-e2e")
        .join(format!("{}-{}-{case}", std::process::id(), nanos));
    recovery_harness_at(root)
}

/// Re-open the durable records through a fresh service owner, which is the
/// process-restart seam for the operator recovery tests below.
fn recovery_harness_at(root: PathBuf) -> RecoveryHarness {
    let service_store = FileStore::open(&root).expect("open isolated service store");
    let owner = service_store
        .acquire_service_owner("sec1-reclassification-e2e")
        .expect("own isolated service store");
    let proposals =
        Arc::new(ChangeProposalStore::open_with_owner(owner.clone()).expect("open proposal store"));
    let history =
        Arc::new(SourceHistoryStore::open_with_owner(owner).expect("open source-history store"));

    let sink = Arc::new(MemoryAuditSink::default());
    let key = SigningKey::new("sec1-e2e", b"0123456789abcdef0123456789abcdef".to_vec())
        .expect("valid synthetic signing key");
    let auditor = Arc::new(Auditor::new(
        Box::new(SharedMemorySink(Arc::clone(&sink))),
        key,
    ));

    // The level ceiling permits DDL, while the current live level remains
    // READ_ONLY.  A stored `READ_ONLY` verdict would be enough to execute only
    // if an apply path trusted it instead of classifying the real DDL now.
    let execute_calls = Arc::new(AtomicUsize::new(0));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(RecordingConnection {
            execute_calls: Arc::clone(&execute_calls),
        }),
        Some("sec1".to_owned()),
        SessionLevelState::new(OperatingLevel::Ddl, false),
    );
    let report = CapabilitiesReport::new(
        "0.9.0-test",
        Vec::new(),
        OperatingLevel::ReadOnly,
        FeatureTiers {
            live_db: false,
            engine: true,
            http_transport: true,
        },
    );
    let server = OracleMcpServer::new(
        "0.9.0-test",
        oraclemcp_core::tools::ToolRegistry::new(),
        report,
        Arc::new(RecoveryDispatch { dispatcher }),
    );
    let config = HttpTransportConfig {
        operator_auditor: Some(auditor),
        change_proposals: Some(proposals),
        source_history: Some(history),
        ..Default::default()
    };
    RecoveryHarness {
        root,
        server,
        config,
        execute_calls,
    }
}

fn operator_post(path: &'static str, body: Value) -> HttpRequest {
    HttpRequest::new(
        "POST",
        path,
        [
            ("host", "127.0.0.1"),
            ("content-type", "application/json"),
            ("accept", "application/json"),
        ],
        body.to_string().into_bytes(),
    )
    .with_peer_loopback(true)
}

fn body(response: &HttpResponse) -> Value {
    serde_json::from_slice(&response.body).expect("operator response is JSON")
}

fn draft_proposal(server: &OracleMcpServer, config: &HttpTransportConfig, sql: &str) -> String {
    let response = handle_http_request(
        server,
        config,
        operator_post(
            "/operator/v1/change-proposals/draft",
            json!({
                "profile": "sec1",
                "author": "human",
                "title": "forged persisted approval must not execute",
                "stored_verdict": {
                    "required_level": "READ_ONLY",
                    "danger": "SAFE",
                    "note": FORGED_STORED_ALLOW,
                },
                "statements": [{
                    "sql_template": sql,
                    "unit": "ddl",
                    "commit": true,
                    "stored_verdict": {
                        "required_level": "READ_ONLY",
                        "danger": "SAFE",
                        "note": FORGED_STORED_ALLOW,
                    },
                }],
            }),
        ),
    );
    assert_eq!(response.status, 200, "draft response: {}", body(&response));
    body(&response)["data"]["proposal"]["id"]
        .as_str()
        .expect("proposal id")
        .to_owned()
}

fn apply_and_assert_live_refusal(harness: &RecoveryHarness, proposal_id: &str, expected_sql: &str) {
    let response = handle_http_request(
        &harness.server,
        &harness.config,
        operator_post(
            "/operator/v1/change-proposals/apply",
            json!({
                "proposal_id": proposal_id,
                "confirm": "forged-stored-approval",
                "commit": true,
                "idempotency_key": format!("sec1-{proposal_id}"),
            }),
        ),
    );
    assert_eq!(response.status, 200, "apply is an operator envelope");
    let response = body(&response);
    let result = &response["data"]["results"][0];
    assert_eq!(
        response["data"]["status"],
        json!("stopped_on_failure"),
        "live refusal stops recovery apply: {response}"
    );
    assert_eq!(
        result["reclassified"]["required_level"],
        json!("DDL"),
        "apply re-classifies the persisted SQL, not the forged READ_ONLY verdict"
    );
    assert_eq!(
        result["stored_verdict_ignored"],
        json!(true),
        "stored authorization metadata is explicitly ignored at apply"
    );
    assert_eq!(
        result["action_response"]["data"]["mcp_response"]["result"]["structuredContent"]["error_class"],
        json!("OPERATING_LEVEL_TOO_LOW"),
        "the real served dispatcher rejects live DDL at READ_ONLY: {response}"
    );
    assert!(
        result["sql_sha256"].as_str().is_some_and(|_| true),
        "apply reports a digest, never raw persisted SQL"
    );
    assert_eq!(
        harness.execute_calls.load(Ordering::SeqCst),
        0,
        "{expected_sql:?} must be refused before the database execute seam"
    );
}

fn inject_forged_stored_allow(root: &std::path::Path, proposal_id: &str) {
    let path = root
        .join("change-proposals")
        .join(format!("{proposal_id}.json"));
    let mut proposal: Value = serde_json::from_slice(
        &fs::read(&path).expect("recovery proposal persisted before tampering"),
    )
    .expect("recovery proposal JSON");
    let forged = json!({
        "required_level": "READ_ONLY",
        "danger": "SAFE",
        "note": FORGED_STORED_ALLOW,
    });
    proposal["stored_verdict"] = forged.clone();
    proposal["statements"][0]["stored_verdict"] = forged;
    fs::write(
        path,
        serde_json::to_vec_pretty(&proposal).expect("serialize tampered proposal"),
    )
    .expect("persist tampered stored verdict");
}

fn elevate_to_ddl(dispatcher: &OracleDispatcher, ttl_seconds: u64) {
    let preview = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "DDL", "ttl_seconds": ttl_seconds }),
        )
        .expect("DDL elevation preview");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("DDL elevation preview mints its one-use grant");
    let applied = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({
                "level": "DDL",
                "ttl_seconds": ttl_seconds,
                "execute": true,
                "confirm": confirm,
            }),
        )
        .expect("apply DDL elevation");
    assert_eq!(applied["changed"], json!(true));
}

fn stored_ddl_confirmation(dispatcher: &OracleDispatcher) -> String {
    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({ "sql": SYNTHETIC_DDL }))
        .expect("live DDL elevation can issue a confirmation");
    assert_eq!(preview["required_level"], json!("DDL"));
    preview["execute_confirmation"]["confirm"]
        .as_str()
        .expect("preview stores an allowed DDL confirmation")
        .to_owned()
}

fn assert_live_ddl_refusal_after_recovery(
    dispatcher: &OracleDispatcher,
    stored_confirmation: &str,
    execute_calls: &AtomicUsize,
) {
    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": SYNTHETIC_DDL,
                "confirm": stored_confirmation,
                "commit": true,
            }),
        )
        .expect_err("the current guard must refuse the formerly authorized DDL");
    assert_eq!(
        err.error_class,
        ErrorClass::OperatingLevelTooLow,
        "the live classifier and current READ_ONLY level reject before consuming a stored approval: {err:?}"
    );
    assert_eq!(
        execute_calls.load(Ordering::SeqCst),
        0,
        "live refusal must prevent all database execute calls"
    );
}

#[test]
fn change_proposal_apply_ignores_forged_persisted_read_only_verdict_for_live_ddl() {
    let harness = recovery_harness("change-proposal");
    let proposal_id = draft_proposal(&harness.server, &harness.config, SYNTHETIC_DDL);

    apply_and_assert_live_refusal(&harness, &proposal_id, SYNTHETIC_DDL);
}

#[test]
fn failed_change_proposal_apply_reclassifies_again_on_recovery_retry() {
    let harness = recovery_harness("failed-apply-retry");
    let proposal_id = draft_proposal(&harness.server, &harness.config, SYNTHETIC_DDL);

    apply_and_assert_live_refusal(&harness, &proposal_id, SYNTHETIC_DDL);
    apply_and_assert_live_refusal(&harness, &proposal_id, SYNTHETIC_DDL);
}

#[test]
fn restart_recovery_reopens_a_forged_proposal_but_reclassifies_before_apply() {
    let initial = recovery_harness("restart");
    let proposal_id = draft_proposal(&initial.server, &initial.config, SYNTHETIC_DDL);
    let root = initial.root.clone();

    // Drop every first-process owner before opening the same durable state as a
    // fresh server. The proposal's stored verdict survives this boundary, but
    // no prior dispatcher decision does.
    drop(initial);
    let recovered = recovery_harness_at(root);

    apply_and_assert_live_refusal(&recovered, &proposal_id, SYNTHETIC_DDL);
}

#[test]
fn expired_elevation_reclassifies_before_using_a_stored_ddl_confirmation() {
    let execute_calls = Arc::new(AtomicUsize::new(0));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(RecordingConnection {
            execute_calls: Arc::clone(&execute_calls),
        }),
        Some("sec1-expiry".to_owned()),
        SessionLevelState::new(OperatingLevel::Ddl, false),
    );

    elevate_to_ddl(&dispatcher, 1);
    let stored_confirmation = stored_ddl_confirmation(&dispatcher);
    thread::sleep(Duration::from_millis(1_100));

    // TTL expiry is passive: no lifecycle callback clears the confirmation.
    // The only safe outcome is for `oracle_execute` to freshly classify and
    // gate the DDL at its now-READ_ONLY live level before that stored grant can
    // be consumed.
    assert_live_ddl_refusal_after_recovery(&dispatcher, &stored_confirmation, &execute_calls);
}

#[test]
fn profile_switch_reentry_reclassifies_before_using_a_stored_ddl_confirmation() {
    let execute_calls = Arc::new(AtomicUsize::new(0));
    let replacement_execute_calls = Arc::clone(&execute_calls);
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(RecordingConnection {
            execute_calls: Arc::clone(&execute_calls),
        }),
        Some("sec1-before-switch".to_owned()),
        SessionLevelState::new(OperatingLevel::Ddl, false),
        Arc::new(move |_cx, _profile| {
            let execute_calls = Arc::clone(&replacement_execute_calls);
            Box::pin(async move {
                Ok(ProfileConnectionBundle::new(
                    Box::new(RecordingConnection { execute_calls }),
                    None,
                ))
            })
        }),
    );

    elevate_to_ddl(&dispatcher, 60);
    let stored_confirmation = stored_ddl_confirmation(&dispatcher);
    dispatcher
        .dispatch(
            "oracle_switch_profile",
            json!({ "profile": "sec1-after-switch" }),
        )
        .expect("profile switch reconnects into the standalone READ_ONLY policy");

    // A switch both replaces the connection and lowers the live policy. The
    // execute path must classify the original DDL against that new state before
    // it considers the pre-switch confirmation.
    assert_live_ddl_refusal_after_recovery(&dispatcher, &stored_confirmation, &execute_calls);
}

#[test]
fn session_recycle_rearms_read_only_before_using_a_stored_ddl_confirmation() {
    let execute_calls = Arc::new(AtomicUsize::new(0));
    let first_query_calls = Arc::new(AtomicUsize::new(0));
    let first_close_calls = Arc::new(AtomicUsize::new(0));
    let connector_calls = Arc::new(AtomicUsize::new(0));
    let replacement_query_calls = Arc::new(AtomicUsize::new(0));
    let replacement_execute_calls = Arc::clone(&execute_calls);
    let replacement_query_calls_for_connector = Arc::clone(&replacement_query_calls);
    let connector_calls_for_connector = Arc::clone(&connector_calls);
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(RecoverableReadConnection {
            query_calls: Arc::clone(&first_query_calls),
            execute_calls: Arc::clone(&execute_calls),
            close_calls: Arc::clone(&first_close_calls),
        }),
        Some("sec1-recycle".to_owned()),
        SessionLevelState::new(OperatingLevel::Ddl, false),
        Arc::new(move |_cx, generation| {
            assert_eq!(generation.profile(), "sec1-recycle");
            connector_calls_for_connector.fetch_add(1, Ordering::SeqCst);
            let query_calls = Arc::clone(&replacement_query_calls_for_connector);
            let execute_calls = Arc::clone(&replacement_execute_calls);
            Box::pin(async move {
                Ok(ProfileConnectionBundle::new(
                    Box::new(RecycledReadOnlyConnection {
                        query_calls,
                        execute_calls,
                    }),
                    None,
                ))
            })
        }),
    );

    elevate_to_ddl(&dispatcher, 60);
    let stored_confirmation = stored_ddl_confirmation(&dispatcher);
    let first = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({ "owner": "APP", "table": "ORDERS", "max_rows": 1 }),
        )
        .expect_err("first uncertain pinned read records a recoverable quarantine");
    assert_eq!(first.error_class, ErrorClass::Timeout);
    assert_eq!(first_query_calls.load(Ordering::SeqCst), 1);

    let second = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({ "owner": "APP", "table": "ORDERS", "max_rows": 1 }),
        )
        .expect("recoverable quarantine reconnects and retries on the replacement session");
    assert_eq!(second["rows"][0]["RECYCLE_MARKER"], json!("reconnected"));
    assert_eq!(
        connector_calls.load(Ordering::SeqCst),
        1,
        "A4e recovery must open exactly one replacement session"
    );
    assert_eq!(
        first_close_calls.load(Ordering::SeqCst),
        1,
        "the quarantined pinned session is closed after recycle"
    );
    assert_eq!(
        replacement_query_calls.load(Ordering::SeqCst),
        1,
        "the successful sample read must come from the recycled session"
    );
    assert_eq!(
        execute_calls.load(Ordering::SeqCst),
        0,
        "A4e read recovery itself must not execute the stored DDL"
    );

    // The pre-recycle confirmation is durable caller state.  The safe recovery
    // path is not "the token disappeared"; it is a fresh classify/check against
    // the post-reconnect READ_ONLY level before any DDL reaches the database.
    assert_live_ddl_refusal_after_recovery(&dispatcher, &stored_confirmation, &execute_calls);
}

#[test]
fn source_history_revert_apply_ignores_tampered_read_only_verdict_for_live_ddl() {
    let harness = recovery_harness("source-history-revert");
    let history = harness
        .config
        .source_history
        .as_ref()
        .expect("source history configured");
    let target = SourceObjectTarget {
        owner: Some("APP".to_owned()),
        owner_quoted: false,
        name: "SEC1_REVERT_PROBE".to_owned(),
        name_quoted: false,
        object_type: "PROCEDURE".to_owned(),
    };
    let snapshot =
        history
            .record_snapshot(SourceSnapshotDraft {
                profile: "sec1".to_owned(),
                owner: "APP".to_owned(),
                owner_quoted: false,
                name: "SEC1_REVERT_PROBE".to_owned(),
                name_quoted: false,
                object_type: "PROCEDURE".to_owned(),
                target_identity_sha256: target.identity_sha256("APP"),
                source_kind: "all_source".to_owned(),
                source: REVERT_SOURCE.to_owned(),
                proposal_id: "prior-reviewed-change".to_owned(),
                statement_id: "prior-reviewed-statement".to_owned(),
                statement_sql_sha256:
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                        .to_owned(),
                lane_id: None,
                subject_id_hash: "sha256:recovery-test".to_owned(),
            })
            .expect("persist source snapshot");

    let revert = handle_http_request(
        &harness.server,
        &harness.config,
        operator_post(
            "/operator/v1/source-history/revert",
            json!({ "snapshot_id": snapshot.id }),
        ),
    );
    assert_eq!(revert.status, 200, "revert drafts a review proposal");
    let proposal_id = body(&revert)["data"]["proposal"]["id"]
        .as_str()
        .expect("source-history revert proposal id")
        .to_owned();

    // This is the recovery-specific adversary: the stored source snapshot is
    // legitimate, but an on-disk review record is altered before its later
    // apply.  The recovery path must treat that stored verdict as evidence only.
    inject_forged_stored_allow(&harness.root, &proposal_id);
    apply_and_assert_live_refusal(&harness, &proposal_id, REVERT_SOURCE);
}

/// WRITE-INTENT RECOVERY — fail-closed by design, no replay.
///
/// A writable server that crashes mid-write leaves a durable "pending" intent.
/// On restart the recovery path must NOT silently re-execute that non-idempotent
/// work and must NOT treat any stored outcome as authorization: the intent has
/// to come back still-unresolved so the startup gate
/// (`finish_write_intent_log_build`, unit-tested in main_tests) refuses writable
/// startup with `ORACLEMCP_WRITE_INTENT_IN_DOUBT` until a human verifies the
/// database outcome. This test proves the recovery half of that contract through
/// the public `WriteIntentLog` API: a pending intent that survives a process
/// boundary is recovered as unresolved — never auto-resolved, never dropped.
#[test]
fn write_intent_restart_recovers_in_doubt_and_never_auto_resolves() {
    use oraclemcp_core::{WriteIntent, WriteIntentDetails, WriteIntentLog};
    use oraclemcp_guard::ExecGrantBinding;

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let sql = "UPDATE employees SET salary = salary * 2 WHERE employee_id = 100";
    let binding = ExecGrantBinding::new("sess-1", "lane-1", "principal-1", 1);

    // First process: a writable server records a pending intent and then dies
    // before resolving it (the crash). Nothing here calls `resolve`.
    let intent_id = {
        let log = WriteIntentLog::open(root).expect("open intent log");
        let intent = WriteIntent::new(WriteIntentDetails {
            idempotency_key_material: "grant-sec1-write-intent",
            subject: "profile:dev",
            active_profile: Some("dev"),
            tool: "oracle_execute",
            sql,
            required_level: OperatingLevel::ReadWrite,
            binding: &binding,
        });
        log.append_pending(intent).expect("append pending intent")
    };

    // Second process: recovery reopens the same durable state. The recovered
    // intent must still be in doubt — a recovery path that auto-resolved or
    // replayed it would be silently re-executing non-idempotent work, which is
    // exactly the stored-verdict-trust hazard SEC-1 forbids.
    let recovered = WriteIntentLog::open(root).expect("reopen intent log after restart");
    let unresolved = recovered.unresolved().expect("recover unresolved intents");
    assert_eq!(
        unresolved.len(),
        1,
        "the in-doubt intent must survive the restart unresolved; a recovery \
         path that dropped or auto-resolved it would re-execute work silently"
    );
    assert_eq!(
        unresolved[0].intent_id, intent_id,
        "recovery surfaces the same intent, identified by its stable id"
    );
    assert_eq!(
        unresolved[0].sql_sha256,
        oraclemcp_audit::sha256_hex(sql.as_bytes()),
        "recovery preserves the exact SQL digest; nothing is re-derived or \
         re-classified from a stored authorization"
    );

    // The only way out is an explicit operator resolution after verifying the
    // database — recovery itself never supplies an outcome.
    recovered
        .resolve(&intent_id, oraclemcp_core::WriteIntentOutcome::RolledBack)
        .expect("operator resolves the in-doubt intent");
    assert!(
        recovered
            .unresolved()
            .expect("re-read unresolved")
            .is_empty(),
        "only an explicit resolution clears the in-doubt intent"
    );
}
