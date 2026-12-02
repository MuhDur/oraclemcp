use std::{sync::Arc, time::Duration};

use asupersync::Cx;
use oraclemcp::dispatch::{OracleDispatcher, ProfileDrainState};
use oraclemcp_audit::Auditor;
use oraclemcp_core::{DispatchContext, ToolDispatch, WriteIntentLog};
use oraclemcp_db::{OracleConnection, read_edition_branch, read_edition_connection_state};
use oraclemcp_error::{ErrorClass, ErrorEnvelope, ReasonCategory};
use oraclemcp_guard::{OperatingLevel, SessionLevelState};
use serde_json::{Value, json};

fn ddl_session() -> SessionLevelState {
    let mut level = SessionLevelState::new(OperatingLevel::Ddl, false);
    level.set_current_level(OperatingLevel::Ddl).unwrap();
    level
}

async fn call_change_request(
    dispatcher: &OracleDispatcher,
    cx: &Cx,
    args: Value,
) -> Result<Value, ErrorEnvelope> {
    match ToolDispatch::dispatch(
        dispatcher,
        cx,
        DispatchContext::default(),
        "oracle_change_request",
        args,
    )
    .await
    {
        asupersync::Outcome::Ok(value) => Ok(value),
        asupersync::Outcome::Err(error) => Err(error),
        outcome => Err(ErrorEnvelope::new(
            ErrorClass::Internal,
            format!("unexpected dispatch outcome {outcome:?}"),
        )),
    }
}

#[test]
#[ignore = "uses a run-owned schema and child on the disposable XE21 or FREE23 lab"]
fn w12_open_confirmed_creates_child_and_records_four_editions_live() {
    struct OpenFixture;
    impl ToolDispatch for OpenFixture {
        fn request_timeout_ceiling(&self) -> Result<Duration, ErrorEnvelope> {
            Ok(Duration::from_secs(90))
        }
        fn dispatch<'a>(
            &'a self,
            cx: &'a Cx,
            _: DispatchContext<'a>,
            _: &'a str,
            _: Value,
        ) -> oraclemcp_core::DispatchFuture<'a> {
            Box::pin(async move {
                match Box::pin(run_open_live(cx)).await {
                    Ok(()) => asupersync::Outcome::Ok(Value::Null),
                    Err(error) => {
                        asupersync::Outcome::Err(ErrorEnvelope::new(ErrorClass::Internal, error))
                    }
                }
            })
        }
    }
    let lane = oraclemcp_core::LaneRuntime::spawn_default("edition-open", Arc::new(OpenFixture));
    let result = oraclemcp_core::block_on_lane_bridge(async {
        let cx = Cx::current().unwrap();
        let value = lane
            .dispatch(&cx, DispatchContext::default(), "edition-open", json!({}))
            .await;
        ToolDispatch::close(
            &lane,
            &cx,
            oraclemcp_core::DispatchCloseReason::ServerShutdown,
        )
        .await
        .unwrap();
        value
    });
    assert!(matches!(result, asupersync::Outcome::Ok(_)), "{result:?}");
}

async fn run_open_live(cx: &Cx) -> Result<(), String> {
    use oraclemcp_core::FileStore;
    use oraclemcp_db::{OracleConnectOptions, RustOracleConnection};
    let opt = OracleConnectOptions {
        connect_string: std::env::var("ORACLEMCP_TEST_DSN").map_err(|_| "missing lab DSN")?,
        username: Some(std::env::var("ORACLEMCP_TEST_USER").map_err(|_| "missing lab admin")?),
        password: Some(
            std::env::var("ORACLEMCP_TEST_PASSWORD").map_err(|_| "missing lab password")?,
        ),
        call_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    };
    if !matches!(
        opt.connect_string.as_str(),
        "localhost:1520/XEPDB1" | "localhost:1523/FREEPDB1"
    ) {
        return Err("select the disposable XE21 or FREE23 lab".into());
    }
    let admin = RustOracleConnection::connect(cx, opt.clone())
        .await
        .map_err(|e| e.to_string())?;
    let original = read_edition_connection_state(cx, &admin)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!(
        "database default before fixture: {}",
        original.database_default
    );
    let mut nonce = [0; 8];
    getrandom::getrandom(&mut nonce).map_err(|e| e.to_string())?;
    let suffix = format!("{:016X}", u64::from_be_bytes(nonce));
    let schema = format!("OMCP_W12U_{suffix}");
    let child = format!("OMCP_W12E_{suffix}");
    let branch = read_edition_branch(cx, &admin, &original.database_default, &child)
        .await
        .map_err(|e| e.to_string())?;
    if branch.iter().any(|e| {
        e.edition_name == child || e.parent_edition.as_ref() == Some(&original.database_default)
    }) {
        return Err(
            "the current default has an existing child or the run's edition name is occupied"
                .into(),
        );
    }
    let id = |kind: &str| {
        let query = match kind {
            "user" => "SELECT user_id AS id FROM SYS.dba_users WHERE username = :1",
            _ => {
                "SELECT object_id AS id FROM SYS.dba_objects WHERE owner = 'SYS' AND object_type='EDITION' AND object_name=:1 AND subobject_name IS NULL"
            }
        };
        let name = if kind == "user" {
            schema.clone()
        } else {
            child.clone()
        };
        let conn = &admin;
        async move {
            let rows = conn
                .query_rows(cx, query, &[name.into()])
                .await
                .map_err(|e| e.to_string())?;
            match rows.as_slice() {
                [] => Ok(None),
                [row] => row
                    .parse_i64("ID")
                    .filter(|n| *n > 0)
                    .map(Some)
                    .ok_or("invalid fixture object identity".to_owned()),
                _ => Err("fixture identity ambiguous".into()),
            }
        }
    };
    if id("user").await?.is_some() || id("edition").await?.is_some() {
        return Err("fixture name occupied".into());
    }
    admin
        .execute(cx, &format!("CREATE USER {schema} NO AUTHENTICATION"), &[])
        .await
        .map_err(|e| format!("create schema-only fixture: {e}"))?;
    let user_id = id("user")
        .await?
        .ok_or("created schema identity unavailable")?;
    eprintln!("run-owned schema {schema} id {user_id}, intended child {child}");
    let mut edition_id = None;
    let result = async {
        admin.execute(cx,&format!("ALTER USER {schema} ENABLE EDITIONS"),&[]).await.map_err(|e| format!("enable editions on fixture: {e}"))?;
        let conn = RustOracleConnection::connect(cx,opt.clone()).await.map_err(|e|e.to_string())?;
        conn.execute(cx,&format!("ALTER SESSION SET CURRENT_SCHEMA = {schema}"),&[]).await.map_err(|e| format!("select fixture schema: {e}"))?;
        let expected = read_edition_connection_state(cx,&conn).await.map_err(|e|e.to_string())?;
        let tmp = tempfile::tempdir().map_err(|e|e.to_string())?;
        let owner = FileStore::open(tmp.path()).and_then(|store| store.acquire_service_owner("edition-test")).map_err(|e|e.to_string())?;
        let cfg = oraclemcp_config::OracleMcpConfig::from_toml_str(
            "[[profiles]]\nname='development'\nconnect_string='localhost:1521/dev'\n\
             edition_change_requests=true\nmax_level='DDL'"
        ).map_err(|error| error.to_string())?;
        let dispatcher = OracleDispatcher::new_with_profile_level(Box::new(conn),Some("development".into()),ddl_session())
            .with_profile_drain_state(ProfileDrainState::from_config(cfg))
            .with_edition_owner(Some(owner.clone()))
            .with_write_intent_log(Arc::new(WriteIntentLog::open_with_owner(owner).map_err(|e|e.to_string())?))
            .with_auditor(Arc::new(Auditor::new(Box::new(oraclemcp_audit::MemoryAuditSink::new()),
                oraclemcp_audit::SigningKey::new("edition-test",vec![34;32]).map_err(|e|e.to_string())?)));
        let exercised: Result<(), String> = async {
            let call = |args| call_change_request(&dispatcher, cx, args);
            let report = |e: ErrorEnvelope| format!("{:?}: {} ({:?})", e.error_class, e.message, e.impact_decisive);
            let mut args = json!({"action":"open","base_edition":original.database_default,"child_edition":child});
            let mut wrong = args.clone();
            wrong["base_edition"] = json!("OMCP_OTHER_BASE");
            let mut unapproved = wrong.clone();
            unapproved["confirm"] = json!("invalid-confirmation");
            let unauthorized = call(unapproved).await.err().ok_or("unapproved open was accepted")?;
            if unauthorized.error_class != ErrorClass::ChallengeRequired || unauthorized.statement_outcome != Some(oraclemcp_error::StatementOutcome::NotStarted) {
                return Err(format!("invalid confirmation must be refused before base inspection: {unauthorized:?}"));
            }
            let refused = call(wrong).await.err().ok_or("wrong base was accepted")?;
            if refused.structured_reason.map(|r|r.category)!=Some(ReasonCategory::DefaultNotBase) { return Err("wrong base lost its typed refusal".into()); }
            let preview = call(args.clone()).await.map_err(report)?;
            let unchanged = read_edition_branch(cx,&admin,&original.database_default,&child).await.map_err(|e|e.to_string())?;
            if unchanged != branch || id("edition").await?.is_some() { return Err("open preview changed the edition branch".into()); }
            args["confirm"] = json!(preview["confirm"].as_str().ok_or("open preview has no confirmation")?);
            let applied = call(args).await;
            edition_id = id("edition").await?;
            eprintln!("run-owned child {child} object ID {edition_id:?}");
            let applied = applied.map_err(report)?;
            if edition_id.is_none() { return Err("confirmed open produced no child".into()); }
            let cr = applied["change_request_id"].as_str().ok_or("missing change_request_id")?;
            let status = call(json!({"action":"status","change_request_id":cr})).await.map_err(report)?;
            if status["opened_on"] != json!(expected) || status["request"]["status"] != "open" || status["request"]["objects"] != json!([]) {
                return Err("stored open observation, state or manifest disagrees with Oracle".into());
            }
            let duplicate = call(json!({"action":"open","base_edition":original.database_default,"child_edition":format!("OMCP_DUP_{suffix}")})).await
                .err().ok_or("second request accepted")?;
            if duplicate.structured_reason.map(|r|r.category)!=Some(ReasonCategory::EditionCrConflict) { return Err("second request lost its typed conflict".into()); }
            Ok(())
        }.await;
        if let Err(error) = &exercised {
            eprintln!("edition fixture operation failed: {error}");
        }
        let closed = ToolDispatch::close(&dispatcher, cx, oraclemcp_core::DispatchCloseReason::ServerShutdown)
            .await.map_err(|error| format!("dispatcher shutdown: {}", error.message));
        exercised.and(closed)
    }.await;
    let observed = read_edition_connection_state(cx, &admin)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!(
        "database default after fixture: {}",
        observed.database_default
    );
    if observed.pdb != original.pdb || observed.database_default != original.database_default {
        return Err("lab identity/default changed before cleanup".into());
    }
    if let Some(created) = edition_id {
        let rows = read_edition_branch(cx, &admin, &original.database_default, &child)
            .await
            .map_err(|e| e.to_string())?;
        if id("edition").await? != Some(created)
            || !rows.iter().any(|r| {
                r.edition_name == child
                    && r.parent_edition.as_ref() == Some(&original.database_default)
            })
        {
            return Err("run-owned edition identity changed before cleanup".into());
        }
        admin
            .execute(cx, &format!("DROP EDITION {child} CASCADE"), &[])
            .await
            .map_err(|e| format!("drop run-owned child {child}: {e}"))?;
    }
    if id("user").await? != Some(user_id) {
        return Err("run-owned schema identity changed before cleanup".into());
    }
    admin
        .execute(cx, &format!("DROP USER {schema} CASCADE"), &[])
        .await
        .map_err(|e| format!("drop run-owned schema {schema}: {e}"))?;
    if id("user").await?.is_some()
        || id("edition").await?.is_some()
        || read_edition_branch(cx, &admin, &original.database_default, &child)
            .await
            .map_err(|e| e.to_string())?
            != branch
    {
        return Err("lab teardown did not restore the original branch and schema catalog".into());
    }
    result
}
