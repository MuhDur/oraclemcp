use std::{sync::Arc, time::Duration};

use asupersync::Cx;
use oraclemcp::dispatch::{OracleDispatcher, ProfileDrainState};
use oraclemcp_audit::Auditor;
use oraclemcp_core::{DispatchContext, ToolDispatch, WriteIntentLog};
use oraclemcp_db::{
    CatalogQueryId, OracleConnection, read_edition_branch, read_edition_connection_state,
    run_catalog_query,
};
use oraclemcp_error::{ErrorClass, ErrorEnvelope, ReasonCategory, StatementOutcome};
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
    run_edition_fixture(EditionCase::Open);
}

#[test]
#[ignore = "stages editioned definitions in a disposable XE21 or FREE23 child"]
fn w12_stage_inherited_object_actualizes_only_after_change_live() {
    run_edition_fixture(EditionCase::Stage);
}

#[test]
#[ignore = "stages one definition of every kind in a disposable XE21 or FREE23 child"]
fn w12_stage_creates_each_editionable_kind_only_in_the_child_live() {
    run_edition_fixture(EditionCase::StageKinds);
}

#[test]
#[ignore = "checks typed stage refusals on a disposable XE21 or FREE23 child"]
fn w12_stage_restricted_definitions_preserve_base_and_manifest_live() {
    run_edition_fixture(EditionCase::StageRefusals);
}

#[test]
#[ignore = "stages unusual definition forms in a disposable XE21 or FREE23 child"]
fn w12_stage_reads_headers_and_text_the_way_oracle_does_live() {
    run_edition_fixture(EditionCase::StageForms);
}

#[test]
#[ignore = "leaves unanswered operations on a disposable XE21 or FREE23 lab and settles them"]
fn w12_unanswered_operations_are_settled_from_the_catalog_live() {
    run_edition_fixture(EditionCase::Reconcile);
}

#[test]
#[ignore = "replaces objects Oracle copied into a disposable XE21 or FREE23 child"]
fn w12_stage_replaces_what_oracle_copied_into_the_child_live() {
    run_edition_fixture(EditionCase::StageCopies);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditionCase {
    Open,
    Stage,
    StageKinds,
    StageRefusals,
    StageForms,
    StageCopies,
    Reconcile,
}

fn run_edition_fixture(case: EditionCase) {
    let run = move || {
        let reactor = asupersync::runtime::reactor::create_reactor().expect("native reactor");
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .with_reactor(reactor)
            .build()
            .expect("live runtime");
        runtime.block_on(async {
            let cx = Cx::current().expect("live runtime installs a request Cx");
            Box::pin(run_open_live(&cx, case)).await
        })
    };
    // The server gives the thread of a session the same stack.
    let result = std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(run)
        .expect("live test thread")
        .join()
        .expect("live test thread panicked");
    assert!(result.is_ok(), "{result:?}");
}

fn text(error: impl std::fmt::Display) -> String {
    error.to_string()
}

fn describe(error: ErrorEnvelope) -> String {
    format!(
        "{:?} {:?}: {} ({:?}, {:?})",
        error.error_class,
        error.statement_outcome,
        error.message,
        error.impact_decisive,
        error.impact_advisory
    )
}

async fn preview_stage(
    dispatcher: &OracleDispatcher,
    cx: &Cx,
    request_id: &str,
    source: &str,
) -> Result<Value, ErrorEnvelope> {
    call_change_request(
        dispatcher,
        cx,
        json!({"action":"stage","change_request_id":request_id,"source_code":source}),
    )
    .await
}

async fn stage(
    dispatcher: &OracleDispatcher,
    cx: &Cx,
    request_id: &str,
    source: &str,
) -> Result<Value, String> {
    let preview = preview_stage(dispatcher, cx, request_id, source)
        .await
        .map_err(|error| format!("preview of {source}: {}", describe(error)))?;
    let confirm = preview["confirm"].as_str().ok_or("no stage confirmation")?;
    call_change_request(
        dispatcher,
        cx,
        json!({"action":"stage","change_request_id":request_id,"source_code":source,"confirm":confirm}),
    )
    .await
    .map_err(|error| format!("apply of {source}: {}", describe(error)))
}

/// A policy function that writes in its own transaction shows whether Oracle
/// evaluated it. Compiling static SQL on the table would do that, so stage has
/// to refuse the definition before Oracle parses it.
async fn check_vpd_canary(
    dispatcher: &OracleDispatcher,
    cx: &Cx,
    admin: &dyn OracleConnection,
    request_id: &str,
    schema: &str,
    policy_owner: &str,
) -> Result<(), String> {
    let run = |sql: String| async move {
        admin
            .execute(cx, &sql, &[])
            .await
            .map_err(|error| format!("canary fixture: {error}: {sql}"))
    };
    let calls = || async {
        let sql = format!("SELECT COUNT(*) AS n FROM {policy_owner}.W12_LOG");
        let rows = admin.query_rows(cx, &sql, &[]).await.map_err(text)?;
        rows.first()
            .and_then(|row| row.parse_i64("N"))
            .ok_or_else(|| "canary count unavailable".to_owned())
    };
    let rows = admin
        .query_rows(
            cx,
            "SELECT default_tablespace AS ts FROM SYS.dba_users WHERE username = :1",
            &[policy_owner.into()],
        )
        .await
        .map_err(text)?;
    let tablespace = rows
        .first()
        .and_then(|row| row.text("TS"))
        .ok_or("canary owner has no tablespace")?;
    run(format!(
        "ALTER USER {policy_owner} QUOTA 1M ON {tablespace}"
    ))
    .await?;
    run(format!(
        "CREATE TABLE {policy_owner}.W12_LOG (SOURCE VARCHAR2(16))"
    ))
    .await?;
    run(format!("CREATE TABLE {schema}.W12_GUARDED (N NUMBER)")).await?;
    run(format!(
        "CREATE FUNCTION {policy_owner}.W12_POLICY(o VARCHAR2, n VARCHAR2) RETURN VARCHAR2 \
         AUTHID DEFINER IS PRAGMA AUTONOMOUS_TRANSACTION; BEGIN \
         INSERT INTO {policy_owner}.W12_LOG VALUES ('VPD'); COMMIT; RETURN '1=1'; END;"
    ))
    .await?;
    run(format!(
        "BEGIN DBMS_RLS.ADD_POLICY(object_schema => '{schema}', object_name => 'W12_GUARDED', \
         policy_name => 'W12_CANARY', function_schema => '{policy_owner}', \
         policy_function => 'W12_POLICY', statement_types => 'SELECT', enable => TRUE); END;"
    ))
    .await?;
    let probe = format!("SELECT COUNT(*) AS n FROM {schema}.W12_GUARDED");
    admin.query_rows(cx, &probe, &[]).await.map_err(text)?;
    if calls().await? == 0 {
        return Err("the canary does not react to an ordinary query".into());
    }
    run(format!("DELETE FROM {policy_owner}.W12_LOG")).await?;
    admin.commit(cx).await.map_err(text)?;
    for definition in [
        format!(
            "PROCEDURE {schema}.W12_CANARY AS c NUMBER; BEGIN SELECT COUNT(*) INTO c FROM {schema}.W12_GUARDED; END;"
        ),
        format!("VIEW {schema}.W12_CANARY AS SELECT n FROM {schema}.W12_GUARDED"),
    ] {
        let source = format!("CREATE OR REPLACE {definition}");
        let error = preview_stage(dispatcher, cx, request_id, &source)
            .await
            .err()
            .ok_or_else(|| format!("the canary received a stage preview: {source}"))?;
        eprintln!("canary refusal: {error:?}");
        if error.error_class != ErrorClass::ForbiddenStatement
            || error.statement_outcome != Some(StatementOutcome::NotStarted)
            || error.structured_reason.as_ref().is_none_or(|reason| {
                reason.category != ReasonCategory::ParseCallbackUnproven
                    || reason
                        .offending_construct
                        .as_deref()
                        .is_none_or(|what| !what.contains("callback=VpdPolicy"))
            })
        {
            return Err(format!("the canary refusal has the wrong type: {error:?}"));
        }
        if calls().await? != 0 {
            return Err(format!("stage evaluated the policy function: {source}"));
        }
    }
    Ok(())
}

/// Two more kinds of code that Oracle runs while it only parses a view: the
/// DESCRIBE of a polymorphic table function, and a SQL macro.
async fn check_parse_time_functions(
    dispatcher: &OracleDispatcher,
    cx: &Cx,
    admin: &dyn OracleConnection,
    request_id: &str,
    schema: &str,
    log_owner: &str,
) -> Result<(), String> {
    let log = format!(
        "PROCEDURE NOTE(W VARCHAR2) IS PRAGMA AUTONOMOUS_TRANSACTION; BEGIN \
         INSERT INTO {log_owner}.W12_LOG VALUES (W); COMMIT; END;"
    );
    for ddl in [
        format!("GRANT INSERT ON {log_owner}.W12_LOG TO {schema}"),
        format!("CREATE TABLE {schema}.W12_PLAIN (N NUMBER)"),
        format!(
            "CREATE PACKAGE {schema}.W12_PARSED AS \
             FUNCTION DESCRIBE(T IN OUT DBMS_TF.TABLE_T) RETURN DBMS_TF.DESCRIBE_T; \
             FUNCTION PTF(T TABLE) RETURN TABLE PIPELINED ROW POLYMORPHIC USING W12_PARSED; \
             FUNCTION MACRO RETURN VARCHAR2 SQL_MACRO; END;"
        ),
        format!(
            "CREATE PACKAGE BODY {schema}.W12_PARSED AS {log} \
             FUNCTION DESCRIBE(T IN OUT DBMS_TF.TABLE_T) RETURN DBMS_TF.DESCRIBE_T IS BEGIN \
             NOTE('PTF'); RETURN NULL; END; \
             FUNCTION MACRO RETURN VARCHAR2 SQL_MACRO IS BEGIN \
             NOTE('MACRO'); RETURN 'SELECT N FROM {schema}.W12_PLAIN'; END; END;"
        ),
        // The querying account cannot grant this to itself.
        format!("GRANT EXECUTE ON {schema}.W12_PARSED TO PUBLIC"),
    ] {
        admin.execute(cx, &ddl, &[]).await.map_err(text)?;
    }
    let session = admin.describe(cx).await.map_err(text)?;
    let version = session.server_version.ok_or("no server version")?;
    let user = session.session_user.ok_or("no session user")?;
    let inherit = format!("GRANT INHERIT PRIVILEGES ON USER {user} TO {schema}");
    admin.execute(cx, &inherit, &[]).await.map_err(text)?;
    let calls = || async {
        let sql = format!("SELECT COUNT(*) AS n FROM {log_owner}.W12_LOG");
        let rows = admin.query_rows(cx, &sql, &[]).await.map_err(text)?;
        rows.first()
            .and_then(|row| row.parse_i64("N"))
            .ok_or_else(|| "canary count unavailable".to_owned())
    };
    for from in [
        format!("{schema}.W12_PARSED.PTF({schema}.W12_PLAIN)"),
        format!("{schema}.W12_PARSED.MACRO()"),
    ] {
        let start = calls().await?;
        // This FREE release ends the session with ORA-00600 when the table
        // function is queried, so there only the refusal is checked.
        let runs = version.starts_with("21.") || !from.contains(".PTF(");
        let sql = format!("SELECT n FROM {from}");
        if runs {
            admin.query_rows(cx, &sql, &[]).await.map_err(text)?;
        }
        let before = calls().await?;
        if runs && before == start {
            return Err(format!("Oracle does not run {from} while it parses"));
        }
        let source = format!("CREATE OR REPLACE VIEW {schema}.W12_CANARY AS {sql}");
        let error = preview_stage(dispatcher, cx, request_id, &source)
            .await
            .err()
            .ok_or_else(|| format!("a parse-time function received a preview: {source}"))?;
        eprintln!("parse-time function: {error:?}");
        if error.statement_outcome != Some(StatementOutcome::NotStarted) || calls().await? != before
        {
            return Err(format!("stage ran a parse-time function: {error:?}"));
        }
    }
    Ok(())
}

/// Definitions whose header or text Oracle reads differently from a simple
/// SQL tokenizer, under a profile that requires impact facts.
/// Creating an object under the name of a public synonym invalidates what used
/// the synonym in that schema. The preview names exactly these objects.
async fn check_hidden_public_synonym(
    dispatcher: &OracleDispatcher,
    cx: &Cx,
    admin: &dyn OracleConnection,
    schema: &str,
) -> Result<(), String> {
    let name = schema.replace("OMCP_W12U", "OMCP_W12P");
    let run = |sql: String| async move { admin.execute(cx, &sql, &[]).await.map_err(text) };
    run(format!("CREATE TABLE {schema}.W12_HIDDEN (ID NUMBER)")).await?;
    run(format!(
        "CREATE PUBLIC SYNONYM {name} FOR {schema}.W12_HIDDEN"
    ))
    .await?;
    let checked = async {
        run(format!(
            "CREATE VIEW {schema}.W12_PS_VIEW AS SELECT ID FROM {name}"
        ))
        .await?;
        run(format!(
            "CREATE PROCEDURE {schema}.W12_PS_PROC AS N NUMBER; BEGIN SELECT COUNT(*) INTO N FROM {name}; END;"
        ))
        .await?;
        let create = format!("CREATE TABLE {schema}.{name} (ID NUMBER)");
        let preview = match ToolDispatch::dispatch(
            dispatcher,
            cx,
            DispatchContext::default(),
            "oracle_preview_sql",
            json!({"sql": create, "commit": true}),
        )
        .await
        {
            asupersync::Outcome::Ok(preview) => preview,
            asupersync::Outcome::Err(error) => return Err(describe(error)),
            other => return Err(format!("unexpected preview outcome {other:?}")),
        };
        let predicted: Vec<_> = preview["impact"]["dependents"]["value"]["predicted_invalid_set"]
            .as_array()
            .ok_or_else(|| format!("no prediction: {preview}"))?
            .iter()
            .map(|object| object["name"].as_str().unwrap_or_default().to_owned())
            .collect();
        run(create).await?;
        let invalid: Vec<_> = admin
            .query_rows(
                cx,
                "SELECT object_name FROM SYS.dba_objects WHERE owner = :1 AND status = 'INVALID' AND object_name LIKE 'W12_PS_%' ORDER BY object_name",
                &[schema.into()],
            )
            .await
            .map_err(text)?
            .iter()
            .map(|row| row.text("OBJECT_NAME").unwrap_or_default().to_owned())
            .collect();
        if invalid != ["W12_PS_PROC", "W12_PS_VIEW"] || predicted != invalid {
            return Err(format!(
                "the preview named {predicted:?}, Oracle invalidated {invalid:?}"
            ));
        }
        Ok(())
    }
    .await;
    let dropped = run(format!("DROP PUBLIC SYNONYM {name}")).await.map(drop);
    checked.and(dropped)
}

async fn check_stage_forms(
    dispatcher: &OracleDispatcher,
    relaxed: &OracleDispatcher,
    cx: &Cx,
    admin: &dyn OracleConnection,
    request_id: &str,
    schema: &str,
    child: &str,
) -> Result<(), String> {
    for ddl in [
        format!("CREATE TABLE {schema}.W12_NAMES (ID NUMBER, CALL NUMBER)"),
        format!("CREATE TABLE {schema}.CALL (ID NUMBER)"),
        format!("CREATE OR REPLACE PROCEDURE {schema}.W12_KNOWN AS BEGIN NULL; END;"),
    ] {
        admin.execute(cx, &ddl, &[]).await.map_err(text)?;
    }
    let known = format!("CREATE OR REPLACE PROCEDURE {schema}.W12_KNOWN AS BEGIN NULL; NULL; END;");
    let ordinary = preview_stage(relaxed, cx, request_id, &known)
        .await
        .map_err(describe)?;
    let required = preview_stage(dispatcher, cx, request_id, &known)
        .await
        .map_err(describe)?;
    if !ordinary["confirm"].is_string()
        || !ordinary["strict_impact"].is_null()
        || !required["confirm"].is_string()
        || required["strict_impact"].is_null()
        || required.pointer("/impact/locks/status") != Some(&json!("computed"))
    {
        return Err(format!(
            "stage preview does not follow the impact policy of its profile: {required}"
        ));
    }
    let mut failures = Vec::new();
    for (kind, name, definition) in [
        (
            "VIEW",
            "W12_TEXT",
            format!(
                "VIEW {schema}.W12_TEXT AS SELECT id, 'größe €' AS label FROM {schema}.W12_NAMES"
            ),
        ),
        (
            "PROCEDURE",
            "GRÖßE",
            format!("PROCEDURE {schema}.\"GRÖßE\" AS BEGIN NULL; END;"),
        ),
        (
            "TRIGGER",
            "W12_CALL",
            format!(
                "TRIGGER {schema}.W12_CALL BEFORE INSERT ON {schema}.CALL FOR EACH ROW BEGIN NULL; END;"
            ),
        ),
    ] {
        let source = format!("CREATE OR REPLACE {definition}");
        if let Err(error) = stage(dispatcher, cx, request_id, &source).await {
            failures.push(error);
            continue;
        }
        let actual = run_catalog_query(
            cx,
            admin,
            CatalogQueryId::EditionStageActualObject,
            &[schema.into(), name.into(), kind.into(), child.into()],
        )
        .await
        .map_err(text)?;
        if !matches!(actual.as_slice(), [row] if row.text("STATUS") == Some("VALID")) {
            return Err(format!("{name} is not a valid object of the child"));
        }
    }
    if !failures.is_empty() {
        return Err(failures.join("\n"));
    }
    for (definition, class) in [
        (
            format!("PROCEDURE {schema}.größe AS BEGIN NULL; END;"),
            ErrorClass::InvalidArguments,
        ),
        (
            format!("NO FORCE VIEW {schema}.W12_NO AS SELECT id FROM {schema}.W12_NAMES"),
            ErrorClass::InvalidArguments,
        ),
        (
            format!("SYNONYM {schema}.W12_NOWHERE FOR {schema}.W12_MISSING"),
            ErrorClass::ImpactDecisiveUnavailable,
        ),
    ] {
        let source = format!("CREATE OR REPLACE {definition}");
        let error = preview_stage(dispatcher, cx, request_id, &source)
            .await
            .err()
            .ok_or_else(|| format!("unexpected stage preview: {source}"))?;
        eprintln!("refused form: {error:?}");
        if error.error_class != class
            || error.statement_outcome != Some(StatementOutcome::NotStarted)
        {
            return Err(format!("{source}: {error:?}"));
        }
    }
    Ok(())
}

/// Using a dependent of a changed object makes Oracle copy it into the child,
/// invalid and without any stage. Its new version still has to be stageable.
#[allow(clippy::too_many_arguments)]
async fn check_stage_copies(
    dispatcher: &OracleDispatcher,
    cx: &Cx,
    admin: &dyn OracleConnection,
    child_session: &dyn OracleConnection,
    request_id: &str,
    schema: &str,
    base: &str,
    child: &str,
) -> Result<(), String> {
    for ddl in [
        format!("CREATE PACKAGE {schema}.W12_PK AS PROCEDURE P; END;"),
        format!("CREATE PACKAGE BODY {schema}.W12_PK AS PROCEDURE P IS BEGIN NULL; END; END;"),
        format!("CREATE PROCEDURE {schema}.W12_CALLEE AS BEGIN NULL; END;"),
        format!("CREATE PROCEDURE {schema}.W12_CALLER AS BEGIN {schema}.W12_CALLEE; END;"),
    ] {
        admin.execute(cx, &ddl, &[]).await.map_err(text)?;
    }
    for (changed, call, kind, name, dependent) in [
        (
            format!("PACKAGE {schema}.W12_PK AS PROCEDURE P(N NUMBER); END;"),
            format!("BEGIN {schema}.W12_PK.P(1); END;"),
            "PACKAGE BODY",
            "W12_PK",
            format!(
                "PACKAGE BODY {schema}.W12_PK AS PROCEDURE P(N NUMBER) IS BEGIN NULL; END; END;"
            ),
        ),
        (
            format!("PROCEDURE {schema}.W12_CALLEE(N NUMBER) AS BEGIN NULL; END;"),
            format!("BEGIN {schema}.W12_CALLER; END;"),
            "PROCEDURE",
            "W12_CALLER",
            format!("PROCEDURE {schema}.W12_CALLER AS BEGIN {schema}.W12_CALLEE(1); END;"),
        ),
    ] {
        let changed = format!("CREATE OR REPLACE {changed}");
        stage(dispatcher, cx, request_id, &changed).await?;
        if child_session.execute(cx, &call, &[]).await.is_ok() {
            return Err(format!("{name} still works after its interface changed"));
        }
        let binds = [schema.into(), name.into(), kind.into(), child.into()];
        let copy = run_catalog_query(cx, admin, CatalogQueryId::EditionStageActualObject, &binds)
            .await
            .map_err(text)?;
        if !matches!(copy.as_slice(), [row] if row.text("STATUS") == Some("INVALID")) {
            return Err(format!("Oracle did not copy {name} into the child"));
        }
        let source = format!("CREATE OR REPLACE {dependent}");
        let preview = preview_stage(dispatcher, cx, request_id, &source)
            .await
            .map_err(describe)?;
        if preview["effective_before"]["actual_edition"] != child
            || preview["effective_before"]["status"] != "INVALID"
            || preview["base"]["actual_edition"] != base
        {
            return Err(format!("the preview hides what it replaces: {preview}"));
        }
        let applied = stage(dispatcher, cx, request_id, &source).await?;
        if applied["object"]["current"]["status"] != "VALID"
            || applied["object"]["base"]["actual_edition"] != base
            || applied["outcome"] != "changed"
        {
            return Err(format!("the copy of {name} was not replaced: {applied}"));
        }
        child_session.execute(cx, &call, &[]).await.map_err(text)?;
    }
    // The next stage of the callee invalidates the caller that was recorded
    // as valid. Staging the caller again keeps its original definition.
    for definition in [
        "W12_CALLEE(N NUMBER, M NUMBER) AS BEGIN NULL; END;".to_owned(),
        format!("W12_CALLER AS BEGIN {schema}.W12_CALLEE(1, 2); END;"),
    ] {
        let source = format!("CREATE OR REPLACE PROCEDURE {schema}.{definition}");
        let applied = stage(dispatcher, cx, request_id, &source).await?;
        if applied["object"]["base"]["actual_edition"] != base {
            return Err(format!("a restage lost the original definition: {applied}"));
        }
    }
    Ok(())
}

/// A session that works inside the child edition.
async fn child_session(
    cx: &Cx,
    options: &oraclemcp_db::OracleConnectOptions,
    schema: &str,
    child: &str,
) -> Result<oraclemcp_db::RustOracleConnection, String> {
    let conn = oraclemcp_db::RustOracleConnection::connect(cx, options.clone())
        .await
        .map_err(text)?;
    for (setting, value) in [("EDITION", child), ("CURRENT_SCHEMA", schema)] {
        let statement = format!("ALTER SESSION SET {setting} = {value}");
        conn.execute(cx, &statement, &[]).await.map_err(text)?;
    }
    Ok(conn)
}

/// Leave operations behind whose answer never arrived, then let ordinary
/// requests settle them from the catalog.
#[allow(clippy::too_many_arguments)]
async fn check_reconciliation(
    dispatcher: &OracleDispatcher,
    cx: &Cx,
    admin: &dyn OracleConnection,
    options: &oraclemcp_db::OracleConnectOptions,
    prior: oraclemcp_db::RustOracleConnection,
    owner: &oraclemcp_core::ServiceOwner,
    schema: &str,
    base: &str,
    child: &str,
) -> Result<(), String> {
    use oraclemcp_core::change_proposal::DatabaseIdentity;
    use oraclemcp_core::edition_journal::{
        EditionOperationIntent, EditionOperationJournal, EditionOperationKind, EditionStateSnapshot,
    };
    let journal = EditionOperationJournal::open_with_owner(owner.clone()).map_err(text)?;
    let state = read_edition_connection_state(cx, admin)
        .await
        .map_err(text)?;
    let session = oraclemcp_db::read_edition_operation_session(cx, &prior)
        .await
        .map_err(text)?
        .ok_or("the earlier session has no audit identifier")?;
    let before = EditionStateSnapshot {
        database: DatabaseIdentity::from(&state),
        parent_edition: base.into(),
        parent_exists: true,
        parent_usable: true,
        default_edition: base.into(),
        child_edition: child.into(),
        child_exists: false,
        child_usable: false,
        child_parent: None,
        object_hashes: Default::default(),
    };
    let mut after = before.clone();
    after.child_exists = true;
    after.child_usable = true;
    after.child_parent = Some(base.into());
    let unanswered = |intent: EditionOperationIntent| async {
        let prepared = journal.prepare(intent).map_err(text)?;
        journal
            .execute(prepared, || async {
                ((), StatementOutcome::DdlOutcomeUnknown)
            })
            .await
            .map_err(text)?;
        Ok::<_, String>(())
    };
    let open = |operation: &str, proposal: &str| EditionOperationIntent {
        operation_id: operation.into(),
        kind: EditionOperationKind::Open,
        proposal_id: proposal.into(),
        proposal_revision: 0,
        precondition_digest: before.digest().unwrap(),
        expected_postcondition: after.clone(),
        started_at: 1,
        profile: "development".into(),
        session: Some(session.clone()),
        staged_object: None,
    };
    let args = json!({"action":"open","base_edition":base,"child_edition":child});
    let unresolved = || journal.unresolved().map(|open| open.len()).map_err(text);

    // The statement was sent, no edition exists and its session is connected.
    unanswered(open("lost-1", "edition-lost-1")).await?;
    let error = call_change_request(dispatcher, cx, args.clone())
        .await
        .err()
        .ok_or("an open passed a session that may still run the earlier one")?;
    if error.statement_outcome != Some(StatementOutcome::NotStarted)
        || !error.message.contains("session may still be running")
        || unresolved()? != 1
    {
        return Err(format!("wrong refusal beside a live session: {error:?}"));
    }
    prior.close(cx).await.map_err(text)?;
    let preview = call_change_request(dispatcher, cx, args.clone())
        .await
        .map_err(describe)?;
    if preview["status"] != "preview" || unresolved()? != 0 {
        return Err(format!("the ended operation was not released: {preview}"));
    }

    // The edition was created, but the answer and the request were lost.
    unanswered(open("lost-2", "edition-lost-2")).await?;
    admin
        .execute(
            cx,
            &format!("CREATE EDITION {child} AS CHILD OF {base}"),
            &[],
        )
        .await
        .map_err(text)?;
    let adopted = call_change_request(dispatcher, cx, args)
        .await
        .map_err(describe)?;
    if adopted["reconciled"] != true
        || adopted["change_request_id"] != "edition-lost-2"
        || unresolved()? != 0
    {
        return Err(format!("the created edition was not adopted: {adopted}"));
    }

    // Oracle rejects this view. The same session answers afterwards and finds
    // no such view, so nothing stays open.
    let table = format!("CREATE TABLE {schema}.W12_COLUMNS (ID NUMBER)");
    admin.execute(cx, &table, &[]).await.map_err(text)?;
    let twice = format!(
        "CREATE OR REPLACE VIEW {schema}.W12_TWICE AS SELECT id, id FROM {schema}.W12_COLUMNS"
    );
    let failed = stage(dispatcher, cx, "edition-lost-2", &twice)
        .await
        .err()
        .ok_or("a view with a duplicate column was staged")?;
    eprintln!("rejected view: {failed}");
    if !failed.contains("RolledBack") || !failed.contains("ORA-00957") || unresolved()? != 0 {
        return Err(format!("the rejected view has another outcome: {failed}"));
    }

    // This stage took effect, but neither its answer nor a receipt survived.
    // Its session is still connected.
    let staging = child_session(cx, options, schema, child).await?;
    let session = oraclemcp_db::read_edition_operation_session(cx, &staging)
        .await
        .map_err(text)?;
    let kind = oraclemcp_core::change_proposal::EditionObjectKindV1::Procedure;
    let object = serde_json::to_vec(&(schema, "W12_LOST", kind)).map_err(text)?;
    let mut stage_after = after.clone();
    stage_after.object_hashes.insert(
        oraclemcp_audit::sha256_hex(&object),
        oraclemcp_audit::sha256_hex(b"lost source"),
    );
    unanswered(EditionOperationIntent {
        operation_id: "lost-3".into(),
        kind: EditionOperationKind::Stage,
        proposal_id: "edition-lost-2".into(),
        proposal_revision: 0,
        precondition_digest: after.digest().map_err(text)?,
        expected_postcondition: stage_after,
        started_at: 2,
        profile: "development".into(),
        session,
        staged_object: Some(oraclemcp_core::change_proposal::EditionObjectName {
            owner: schema.into(),
            name: "W12_LOST".into(),
            kind,
        }),
    })
    .await?;
    let lost = format!("CREATE OR REPLACE PROCEDURE {schema}.W12_LOST AS BEGIN NULL; END;");
    staging.execute(cx, &lost, &[]).await.map_err(text)?;
    let next = format!("CREATE OR REPLACE PROCEDURE {schema}.W12_LOST AS BEGIN NULL; NULL; END;");
    let early = preview_stage(dispatcher, cx, "edition-lost-2", &next)
        .await
        .err()
        .ok_or("a stage passed a session that may still run the earlier one")?;
    if !early.message.contains("session may still be running") || unresolved()? != 1 {
        return Err(format!("wrong refusal beside a live session: {early:?}"));
    }
    staging.close(cx).await.map_err(text)?;
    let mut attempts = 0;
    let preview = loop {
        attempts += 1;
        match preview_stage(dispatcher, cx, "edition-lost-2", &next).await {
            Ok(preview) => break preview,
            // Oracle may need a moment to notice that the session is gone.
            Err(error)
                if attempts < 20 && error.message.contains("session may still be running") =>
            {
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(error) => return Err(describe(error)),
        }
    };
    eprintln!("the lost stage was settled in attempt {attempts}");
    if preview["effective_before"]["actual_edition"] != child
        || preview["effective_before"]["status"] != "VALID"
        || !preview["base"].is_null()
        || unresolved()? != 0
    {
        return Err(format!("the preview hides the lost stage: {preview}"));
    }
    let applied = stage(dispatcher, cx, "edition-lost-2", &next).await?;
    if applied["outcome"] != "changed" || unresolved()? != 0 {
        return Err(format!("the next stage was not applied: {applied}"));
    }
    Ok(())
}

async fn check_stage_refusals(
    dispatcher: &OracleDispatcher,
    cx: &Cx,
    admin: &dyn OracleConnection,
    request_id: &str,
    schema: &str,
    disabled_owner: &str,
    child: &str,
) -> Result<(), String> {
    let procedure = format!("CREATE OR REPLACE PROCEDURE {schema}.W12_REF AS BEGIN NULL; END;");
    let oracle_error = |error: oraclemcp_db::DbError| error.to_string();
    admin
        .execute(cx, &procedure, &[])
        .await
        .map_err(oracle_error)?;
    admin
        .execute(
            cx,
            &format!("CREATE NONEDITIONABLE TYPE {schema}.W12_FIXED AS OBJECT (N NUMBER)"),
            &[],
        )
        .await
        .map_err(oracle_error)?;
    admin
        .execute(
            cx,
            &format!("CREATE TABLE {schema}.W12_VALUES (V {schema}.W12_FIXED)"),
            &[],
        )
        .await
        .map_err(oracle_error)?;
    let source_binds = [
        schema.into(),
        "W12_REF".into(),
        "PROCEDURE".into(),
        200.into(),
    ];
    let base = run_catalog_query(cx, admin, CatalogQueryId::ClosureSource, &source_binds)
        .await
        .map_err(oracle_error)?;
    if base.is_empty() {
        return Err("refusal fixture has no inherited source".into());
    }
    let status_args = json!({"action":"status","change_request_id":request_id});
    let before = call_change_request(dispatcher, cx, status_args.clone())
        .await
        .map_err(|error| error.message)?;
    for (definition, reason) in [
        (
            format!(
                "CREATE OR REPLACE NONEDITIONABLE PROCEDURE {schema}.W12_REF AS BEGIN NULL; END;"
            ),
            ReasonCategory::NoneditionableRefused,
        ),
        (
            format!(
                "CREATE OR REPLACE TRIGGER {schema}.W12_TR BEFORE INSERT ON {schema}.W12_VALUES FOR EACH ROW FORWARD CROSSEDITION BEGIN NULL; END;"
            ),
            ReasonCategory::CrosseditionRefused,
        ),
        (
            format!(
                "CREATE OR REPLACE TRIGGER {schema}.W12_TR BEFORE UPDATE OF call ON {schema}.W12_VALUES FOR EACH ROW FORWARD CROSSEDITION BEGIN NULL; END;"
            ),
            ReasonCategory::CrosseditionRefused,
        ),
        (
            format!(
                "CREATE OR REPLACE TRIGGER {schema}.W12_TR AFTER CREATE ON DATABASE BEGIN NULL; END;"
            ),
            ReasonCategory::DbSchemaTriggerRefused,
        ),
        (
            format!(
                "CREATE OR REPLACE TRIGGER {schema}.W12_TR AFTER CREATE ON {schema}.SCHEMA BEGIN NULL; END;"
            ),
            ReasonCategory::DbSchemaTriggerRefused,
        ),
        (
            format!("CREATE TABLE {schema}.W12_OTHER (N NUMBER)"),
            ReasonCategory::NotEditionable,
        ),
        (
            format!("CREATE OR REPLACE LIBRARY {schema}.W12_LIB"),
            ReasonCategory::UnsupportedEditionObjectKind,
        ),
        (
            format!("CREATE OR REPLACE SQL TRANSLATION PROFILE {schema}.W12_SQL"),
            ReasonCategory::UnsupportedEditionObjectKind,
        ),
        (
            format!("CREATE OR REPLACE TYPE {schema}.W12_FIXED AS OBJECT (N NUMBER, M NUMBER)"),
            ReasonCategory::BecameNoneditioned,
        ),
        (
            format!("CREATE OR REPLACE PROCEDURE {disabled_owner}.W12_OFF AS BEGIN NULL; END;"),
            ReasonCategory::EditionsNotEnabled,
        ),
    ] {
        let error = call_change_request(
            dispatcher,
            cx,
            json!({
                "action":"stage", "change_request_id":request_id, "source_code":definition
            }),
        )
        .await
        .err()
        .ok_or_else(|| format!("{reason:?} definition received a stage preview"))?;
        if error.structured_reason.as_ref().map(|r| r.category) != Some(reason)
            || error.statement_outcome != Some(StatementOutcome::NotStarted)
        {
            return Err(format!(
                "expected {reason:?} with NotStarted, received {error:?}"
            ));
        }
        if reason == ReasonCategory::BecameNoneditioned
            && error
                .structured_reason
                .as_ref()
                .and_then(|r| r.offending_construct.as_deref())
                != Some("table-dependent type")
        {
            return Err(
                "stage refused the noneditionable object without observing its dependent table"
                    .into(),
            );
        }
    }
    check_vpd_canary(dispatcher, cx, admin, request_id, schema, disabled_owner).await?;
    check_parse_time_functions(dispatcher, cx, admin, request_id, schema, disabled_owner).await?;
    let after = call_change_request(dispatcher, cx, status_args)
        .await
        .map_err(|error| error.message)?;
    if before != after
        || base
            != run_catalog_query(cx, admin, CatalogQueryId::ClosureSource, &source_binds)
                .await
                .map_err(oracle_error)?
    {
        return Err("refused stage changed proposal or inherited definition".into());
    }
    let actual = admin
        .query_rows(
            cx,
            "SELECT COUNT(*) AS n FROM SYS.dba_objects_ae WHERE owner = :1 AND edition_name = :2",
            &[schema.into(), child.into()],
        )
        .await
        .map_err(oracle_error)?;
    if !matches!(actual.as_slice(), [row] if row.parse_i64("N") == Some(0)) {
        return Err("refused stage actualized an object in the child".into());
    }
    Ok(())
}

async fn run_open_live(cx: &Cx, case: EditionCase) -> Result<(), String> {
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
    if !["localhost:1520/", "localhost:1523/"]
        .iter()
        .any(|lab| opt.connect_string.starts_with(lab))
    {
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
    let disabled_owner = format!("OMCP_W12N_{suffix}");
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
            "user" | "disabled_owner" => {
                "SELECT user_id AS id FROM SYS.dba_users WHERE username = :1"
            }
            _ => {
                "SELECT object_id AS id FROM SYS.dba_objects WHERE owner = 'SYS' AND object_type='EDITION' AND object_name=:1 AND subobject_name IS NULL"
            }
        };
        let name = match kind {
            "user" => schema.clone(),
            "disabled_owner" => disabled_owner.clone(),
            _ => child.clone(),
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
    if id("user").await?.is_some()
        || id("edition").await?.is_some()
        || (case == EditionCase::StageRefusals && id("disabled_owner").await?.is_some())
    {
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
    let mut disabled_owner_id = None;
    let result = async {
        if case == EditionCase::StageRefusals {
            admin.execute(cx, &format!("CREATE USER {disabled_owner} NO AUTHENTICATION"), &[])
                .await.map_err(|e| format!("create nonenabled fixture owner: {e}"))?;
            disabled_owner_id = Some(id("disabled_owner").await?.ok_or("created nonenabled owner has no ID")?);
            eprintln!("run-owned nonenabled schema {disabled_owner} id {disabled_owner_id:?}");
        }
        admin.execute(cx,&format!("ALTER USER {schema} ENABLE EDITIONS"),&[]).await.map_err(|e| format!("enable editions on fixture: {e}"))?;
        let conn = RustOracleConnection::connect(cx,opt.clone()).await.map_err(|e|e.to_string())?;
        conn.execute(cx,&format!("ALTER SESSION SET CURRENT_SCHEMA = {schema}"),&[]).await.map_err(|e| format!("select fixture schema: {e}"))?;
        let expected = read_edition_connection_state(cx,&conn).await.map_err(|e|e.to_string())?;
        let tmp = tempfile::tempdir().map_err(|e|e.to_string())?;
        let owner = FileStore::open(tmp.path()).and_then(|store| store.acquire_service_owner("edition-test")).map_err(|e|e.to_string())?;
        let config = |strict: bool| oraclemcp_config::OracleMcpConfig::from_toml_str(&format!(
            "[[profiles]]\nname='development'\nconnect_string='localhost:1521/dev'\n\
             edition_change_requests=true\nmax_level='DDL'\nrequire_impact={strict}"
        )).map_err(|error| error.to_string());
        // Unusual forms are staged by a profile that insists on complete impact.
        let cfg = config(case == EditionCase::StageForms)?;
        let mut staging_options = opt.clone();
        staging_options.session_statements.push(format!("ALTER SESSION SET CURRENT_SCHEMA = {schema}"));
        let dispatcher = OracleDispatcher::new_with_profile_level(Box::new(conn),Some("development".into()),ddl_session())
            .with_profile_drain_state(ProfileDrainState::from_config(cfg))
            .with_edition_owner(Some(owner.clone()))
            .with_edition_staging(Arc::new(oraclemcp_core::AdmissionController::new(4,4)),Arc::new(move |_| Ok(staging_options.clone())))
            .with_write_intent_log(Arc::new(WriteIntentLog::open_with_owner(owner.clone()).map_err(|e|e.to_string())?))
            .with_auditor(Arc::new(Auditor::new(Box::new(oraclemcp_audit::MemoryAuditSink::new()),
                oraclemcp_audit::SigningKey::new("edition-test",vec![34;32]).map_err(|e|e.to_string())?)));
        let exercised: Result<(), String> = async {
            let call = |args| call_change_request(&dispatcher, cx, args);
            let report = describe;
            if case == EditionCase::Reconcile {
                let prior = RustOracleConnection::connect(cx, opt.clone()).await.map_err(|e| e.to_string())?;
                let checked = Box::pin(check_reconciliation(&dispatcher, cx, &admin, &opt, prior, &owner, &schema, &original.database_default, &child)).await;
                edition_id = id("edition").await?;
                return checked;
            }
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
            if case == EditionCase::StageRefusals {
                check_stage_refusals(&dispatcher, cx, &admin, cr, &schema, &disabled_owner, &child).await?;
            }
            if case == EditionCase::StageForms {
                Box::pin(check_hidden_public_synonym(&dispatcher, cx, &admin, &schema)).await?;
                let conn = RustOracleConnection::connect(cx, opt.clone()).await.map_err(text)?;
                conn.execute(cx, &format!("ALTER SESSION SET CURRENT_SCHEMA = {schema}"), &[]).await.map_err(text)?;
                let mut staging = opt.clone();
                staging.session_statements.push(format!("ALTER SESSION SET CURRENT_SCHEMA = {schema}"));
                let relaxed = OracleDispatcher::new_with_profile_level(Box::new(conn), Some("development".into()), ddl_session())
                    .with_profile_drain_state(ProfileDrainState::from_config(config(false)?))
                    .with_edition_owner(Some(owner.clone()))
                    .with_edition_staging(Arc::new(oraclemcp_core::AdmissionController::new(4, 4)), Arc::new(move |_| Ok(staging.clone())));
                let checked = Box::pin(check_stage_forms(&dispatcher, &relaxed, cx, &admin, cr, &schema, &child)).await;
                let closed = ToolDispatch::close(&relaxed, cx, oraclemcp_core::DispatchCloseReason::ServerShutdown).await;
                checked.and(closed.map_err(describe))?;
            }
            if case == EditionCase::StageCopies {
                let inside = child_session(cx, &opt, &schema, &child).await?;
                let checked = Box::pin(check_stage_copies(&dispatcher, cx, &admin, &inside, cr, &schema, &original.database_default, &child)).await;
                let closed = inside.close(cx).await.map_err(text);
                checked.and(closed)?;
            }
            if matches!(case, EditionCase::Stage | EditionCase::StageKinds) {
                let id=cr;
                let unapproved = call(json!({
                    "action": "stage",
                    "change_request_id": id,
                    "source_code": "no submitted definition",
                    "confirm": "invalid-confirmation"
                })).await.err().ok_or("stage accepted an invalid confirmation")?;
                if unapproved.error_class != ErrorClass::ChallengeRequired
                    || unapproved.statement_outcome != Some(oraclemcp_error::StatementOutcome::NotStarted)
                {
                    return Err(format!("stage read the target before authenticating the confirmation: {unapproved:?}"));
                }
                let baseline=format!("CREATE OR REPLACE PROCEDURE {schema}.W12_PROC AS BEGIN NULL; END;");
                let rewrite=format!("CREATE OR REPLACE PROCEDURE {schema}.W12_PROC AS BEGIN NULL; NULL; END;");
                admin.execute(cx,&baseline,&[]).await.map_err(|e|format!("install base procedure: {e}"))?;
                let read_base=|| async {
                    run_catalog_query(cx,&admin,CatalogQueryId::ClosureSource,&[schema.as_str().into(),"W12_PROC".into(),"PROCEDURE".into(),200.into()]).await.map_err(|e|e.to_string())
                };
                let base=read_base().await?;
                if base.is_empty(){return Err("base procedure fixture has no source".into());}
                let mut last_effective=None;
                let revisions = if case == EditionCase::Stage { vec![(baseline,"no_change"),(rewrite,"changed")] } else { vec![] };
                for (revision,(source,expected)) in revisions.into_iter().enumerate() {
                    let mut args=json!({"action":"stage","change_request_id":id,"source_code":source});
                    let preview=call(args.clone()).await.map_err(report)?;
                    match &last_effective {
                        None if preview["effective_before"]["actual_edition"]!=original.database_default => return Err("first preview failed to identify the inherited object".into()),
                        Some(expected) if expected!=&preview["effective_before"]=> return Err("next preview lost the preceding actual identity".into()),
                        _=>{}
                    }
                    args["confirm"]=json!(preview["confirm"].as_str().ok_or("stage preview supplied no token")?);
                    let applied=call(args).await.map_err(report)?;
                    last_effective=Some(applied["object"]["current"].clone());
                    if applied["outcome"]!=expected || applied["request"]["stage_revision"]!=(revision+1) {
                        return Err(format!("stage result differs from the native effect: {applied}"));
                    }
                    let status=call(json!({"action":"status","change_request_id":id})).await.map_err(report)?;
                    if status["changed_objects"].as_array().map(Vec::len)!=Some(revision) ||
                        status["staged_objects"].as_array().map(Vec::len)!=Some(1) ||
                        status["request"]["status"]!="staged" || read_base().await?!=base {
                        return Err("base source or durable stage manifest differs after apply".into());
                    }
                }
                if case == EditionCase::Stage {
                    return Ok(());
                }
                admin.execute(cx,&format!("CREATE TABLE {schema}.W12_SHARED (ID NUMBER)"),&[]).await.map_err(|e|format!("fixture table: {e}"))?;
                let definitions=[
                    ("FUNCTION","W12_F",format!("FUNCTION {schema}.W12_F RETURN NUMBER IS BEGIN RETURN 1; END;")),
                    ("PACKAGE","W12_PKG",format!("PACKAGE {schema}.W12_PKG AUTHID DEFINER AS FUNCTION F RETURN NUMBER; END;")),
                    ("PACKAGE BODY","W12_PKG",format!("PACKAGE BODY {schema}.W12_PKG AS FUNCTION F RETURN NUMBER IS BEGIN RETURN 1; END; END;")),
                    ("VIEW","W12_V",format!("VIEW {schema}.W12_V AS SELECT ID FROM {schema}.W12_SHARED")),
                    ("SYNONYM","W12_S",format!("SYNONYM {schema}.W12_S FOR {schema}.W12_V")),
                    ("TRIGGER","W12_TR",format!("TRIGGER {schema}.W12_TR BEFORE INSERT ON {schema}.W12_SHARED BEGIN NULL; END;")),
                    ("TYPE","W12_TY",format!("TYPE {schema}.W12_TY AS OBJECT (N NUMBER, MEMBER FUNCTION F RETURN NUMBER)")),
                    ("TYPE BODY","W12_TY",format!("TYPE BODY {schema}.W12_TY AS MEMBER FUNCTION F RETURN NUMBER IS BEGIN RETURN SELF.N; END; END;")),
                ];
                for (index,(kind,name,definition)) in definitions.into_iter().enumerate() {
                    let source=format!("CREATE OR REPLACE {definition}");
                    let mut args=json!({"action":"stage","change_request_id":id,"source_code":source});
                    let preview=call(args.clone()).await.map_err(|e|format!("{kind} preview: {}",report(e)))?;
                    if matches!(kind, "PACKAGE" | "PACKAGE BODY") {
                        let field = preview.pointer("/impact/binding/decisive/compile_parse_closure_digest")
                            .ok_or("stage preview omitted the compile-parse closure")?;
                        let observed: oraclemcp_guard::FieldStatus<[u8; 32]> =
                            serde_json::from_value(field.clone()).map_err(|error| error.to_string())?;
                        if !matches!(observed, oraclemcp_guard::FieldStatus::Computed { .. }) {
                            return Err(format!("{kind} stage preview lacks a computed compile-parse closure"));
                        }
                    }
                    if !preview["effective_before"].is_null() {return Err(format!("fresh {kind} already exists"));}
                    args["confirm"]=json!(preview["confirm"].as_str().ok_or("stage preview missing confirmation")?);
                    let applied=call(args).await.map_err(|e|format!("{kind} apply: {}",report(e)))?;
                    let object=&applied["object"]["current"];
                    if applied["outcome"]!="changed" || applied["request"]["stage_revision"]!=index+1 || object["actual_edition"]!=child {
                        return Err(format!("{kind} failed to produce a changed child object"));
                    }
                    let actual=run_catalog_query(cx,&admin,CatalogQueryId::EditionStageActualObject,
                        &[schema.as_str().into(),name.into(),kind.into(),child.as_str().into()]).await.map_err(|e|e.to_string())?;
                    if actual.len()!=1 || actual[0].parse_i64("OBJECT_ID")!=object["object_id"].as_i64() || actual[0].text("STATUS")!=Some("VALID") {
                        return Err(format!("{kind} staged identity differs from DBA_OBJECTS_AE"));
                    }
                    let parent=run_catalog_query(cx,&admin,CatalogQueryId::EditionStageEffectiveObject,
                        &[schema.as_str().into(),name.into(),kind.into()]).await.map_err(|e|e.to_string())?;
                    if !parent.is_empty() {return Err(format!("{kind} unexpectedly appeared in base"));}
                }
                let status=call(json!({"action":"status","change_request_id":id})).await.map_err(report)?;
                if status["changed_objects"].as_array().map(Vec::len)!=Some(8) || read_base().await?!=base {
                    return Err("final changed manifest or base source differs".into());
                }
            }
            Ok(())
        }.await;
        if let Err(error) = &exercised {
            eprintln!("edition fixture operation failed: {error}");
        }
        let closed = ToolDispatch::close(&dispatcher, cx, oraclemcp_core::DispatchCloseReason::ServerShutdown)
            .await.map_err(|error| format!("dispatcher shutdown: {}", error.message));
        exercised.and(closed)
    }.await;
    let cleanup: Result<(), String> = async {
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
        if let Some(created) = disabled_owner_id {
            if id("disabled_owner").await? != Some(created) {
                return Err("nonenabled fixture owner identity changed before cleanup".into());
            }
            admin
                .execute(cx, &format!("DROP USER {disabled_owner} CASCADE"), &[])
                .await
                .map_err(|e| format!("drop nonenabled fixture owner: {e}"))?;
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
            || (case == EditionCase::StageRefusals && id("disabled_owner").await?.is_some())
            || read_edition_branch(cx, &admin, &original.database_default, &child)
                .await
                .map_err(|e| e.to_string())?
                != branch
        {
            return Err(
                "lab teardown did not restore the original branch and schema catalog".into(),
            );
        }
        Ok(())
    }
    .await;
    match (result, cleanup) {
        (Err(operation), Err(cleanup)) => Err(format!(
            "{operation}; fixture cleanup also failed: {cleanup}"
        )),
        (Err(operation), Ok(())) => Err(operation),
        (Ok(()), cleanup) => cleanup,
    }
}
