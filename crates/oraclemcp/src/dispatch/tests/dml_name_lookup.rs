//! Names in DML that Oracle calls without a routine proof.

use super::*;

#[cfg(feature = "plsql-intelligence")]
mod stored_names;

const UNPROVEN_NAMES: CatalogQueryId = CatalogQueryId::UnprovenNameRoutines;

fn answer_unproven_names(state: &ExecState, answer: Result<Vec<OracleRow>, DbError>) {
    state
        .impact_catalog_reads
        .lock()
        .unwrap()
        .insert(UNPROVEN_NAMES.spec().sql, answer);
}

fn visible_function(name: &str) -> OracleRow {
    semantic_row(&[
        ("OWNER", None),
        ("NAME", Some(name)),
        ("KIND", Some("FUNCTION")),
    ])
}

fn unproven_name_queries(state: &ExecState) -> usize {
    let queried = state.queried.lock().unwrap();
    queried
        .iter()
        .filter(|sql| *sql == UNPROVEN_NAMES.spec().sql)
        .count()
}

/// A dispatcher at READ_WRITE with one write tool that an operator defined.
fn dispatcher_with_write_tool(state: &Arc<ExecState>, sql: &str) -> OracleDispatcher {
    let defs = oraclemcp_core::parse_tools_file(&format!(
        "[[tool]]\nname = \"app_write\"\ndescription = \"Write\"\nsql = \"\"\"{sql}\"\"\"\n"
    ))
    .expect("custom tool parses");
    let loaded = oraclemcp_core::load_tools(
        &defs,
        &Classifier::engine_free_baseline(ClassifierConfig::new()),
        OperatingLevel::ReadWrite,
    )
    .expect("write tool loads");
    OracleDispatcher::new_switchable_with_custom_tools(
        Box::new(ExecRecordingMock::new(Arc::clone(state))),
        Some("dev".to_owned()),
        read_write_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        CustomToolCatalog::new(loaded),
        None,
    )
}

/// Every tool that runs or previews the caller's DML, except scoped grants.
const DML_TOOLS: [&str; 4] = [
    "oracle_preview_sql",
    "oracle_preview_dml",
    "oracle_execute",
    "app_write",
];

fn dml_arguments(tool: &str, sql: &str) -> Value {
    if tool == "app_write" {
        json!({})
    } else {
        json!({ "sql": sql })
    }
}

#[test]
fn every_dml_tool_refuses_a_name_that_oracle_would_call_unproven() {
    for (sql, function, expected) in [
        (
            "UPDATE app.employees SET salary = fx WHERE id = 1",
            "FX",
            "FX can be a function",
        ),
        (
            "UPDATE app.employees SET salary = substring('1', '1') WHERE id = 1",
            "SUBSTRING",
            "SUBSTRING is the name of a function in this database",
        ),
        (
            "INSERT INTO app.employees SELECT * FROM fx()",
            "OTHER",
            "the effects of FX cannot be checked",
        ),
    ] {
        for tool in DML_TOOLS {
            let state = Arc::new(ExecState::default());
            answer_unproven_names(&state, Ok(vec![visible_function(function)]));
            let dispatcher = dispatcher_with_write_tool(&state, sql);
            let result = dispatcher.dispatch(tool, dml_arguments(tool, sql));
            let message = if tool == "oracle_preview_dml" {
                let preview = result.expect("the dry run answers");
                assert_eq!(preview["previewed"], json!(false), "{sql}");
                preview["reason"].as_str().unwrap().to_owned()
            } else {
                let error = result.expect_err("an unproven call is refused");
                assert_eq!(
                    error.error_class,
                    ErrorClass::ForbiddenStatement,
                    "{tool} {sql}: {error:?}"
                );
                assert_eq!(
                    error.statement_outcome,
                    Some(StatementOutcome::NotStarted),
                    "{tool} {sql}"
                );
                error.message
            };
            assert!(message.contains(expected), "{tool} {sql}: {message}");
            assert!(executed_statements(&state).is_empty(), "{tool} {sql}");
        }
    }
}

#[test]
fn dml_without_an_unproven_routine_runs_after_one_lookup() {
    for (sql, lookups) in [
        ("UPDATE app.employees SET salary = 2 WHERE id = 1", 1),
        // Without such a function in the schema, the word is Oracle's to judge.
        (
            "UPDATE app.employees SET salary = substring('1', '1') WHERE id = 1",
            1,
        ),
        ("INSERT INTO app.employees (id) VALUES (1)", 0),
    ] {
        for tool in DML_TOOLS {
            let state = Arc::new(ExecState::default());
            let dispatcher = dispatcher_with_write_tool(&state, sql);
            dispatcher
                .dispatch(tool, dml_arguments(tool, sql))
                .unwrap_or_else(|error| panic!("{tool} {sql}: {error:?}"));
            assert_eq!(unproven_name_queries(&state), lookups, "{tool} {sql}");
            assert_eq!(
                executed_statements(&state).is_empty(),
                tool == "oracle_preview_sql",
                "{tool} {sql}"
            );
        }
    }
    let state = Arc::new(ExecState::default());
    let _ = workspace_dispatcher(&state).dispatch(
        "oracle_query",
        json!({ "sql": "SELECT id FROM app.employees" }),
    );
    assert_eq!(
        unproven_name_queries(&state),
        0,
        "reads have their own proof"
    );
}

#[test]
fn level_and_policy_refusals_come_before_the_name_lookup() {
    let sql = "UPDATE app.employees SET salary = fx WHERE id = 1";
    let deny = sql_policy(vec![policy_rule(
        "deny-update",
        SqlPolicyVerb::Update,
        SqlPolicyEffectConfig::Deny,
    )]);
    for (level, policy) in [
        (
            SessionLevelState::new(OperatingLevel::ReadWrite, false),
            None,
        ),
        (read_write_level(), Some(deny)),
    ] {
        for tool in ["oracle_preview_sql", "oracle_preview_dml", "oracle_execute"] {
            let state = Arc::new(ExecState::default());
            let dispatcher = OracleDispatcher::new_with_profile_level(
                Box::new(ExecRecordingMock::new(Arc::clone(&state))),
                Some("dev".to_owned()),
                level.clone(),
            )
            .with_sql_policy(policy.clone());
            let _ = dispatcher.dispatch(tool, json!({ "sql": sql }));
            assert_eq!(unproven_name_queries(&state), 0, "{tool}");
            let executed = executed_statements(&state);
            assert!(
                !executed.iter().any(|sql| sql.contains("app.employees")),
                "{tool}: {executed:?}"
            );
        }
    }
}

#[test]
fn a_function_created_after_the_preview_is_refused_at_execute() {
    let sql = "UPDATE app.employees SET salary = fx WHERE id = 1";
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    let confirm = preview_confirm(&dispatcher, sql);
    answer_unproven_names(&state, Ok(vec![visible_function("FX")]));
    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirm": confirm }),
        )
        .expect_err("the function exists now");
    assert_eq!(error.error_class, ErrorClass::ForbiddenStatement);
    assert!(executed_statements(&state).is_empty());
}

#[test]
fn a_session_lost_in_the_name_lookup_is_quarantined_and_runs_nothing() {
    let sql = "UPDATE app.employees SET salary = 2 WHERE id = 1";
    for tool in DML_TOOLS {
        let state = Arc::new(ExecState::default());
        answer_unproven_names(&state, Err(killed_wire()));
        let dispatcher = dispatcher_with_write_tool(&state, sql);
        let error = dispatcher
            .dispatch(tool, dml_arguments(tool, sql))
            .expect_err("a lost session cannot continue");
        assert_eq!(error.error_class, ErrorClass::ConnectionFailed, "{tool}");
        assert_eq!(
            error.statement_outcome,
            Some(StatementOutcome::ProtocolUnsynchronized),
            "{tool}"
        );
        assert!(dispatcher.quarantine.lock().unwrap().is_some(), "{tool}");
        assert!(executed_statements(&state).is_empty(), "{tool}");
    }
}

#[test]
fn the_name_check_says_what_is_wrong_and_what_to_do() {
    let refusal = |sql: &str, answer: Result<Vec<OracleRow>, DbError>| {
        let state = Arc::new(ExecState::default());
        answer_unproven_names(&state, answer);
        let conn = ExecRecordingMock::new(state);
        let quarantine = SyncMutex::new(None);
        let error = RuntimeBuilder::current_thread()
            .build()
            .expect("test runtime")
            .block_on(async {
                let cx = Cx::current().expect("current context");
                served_classifier::require_no_unproven_routine(&cx, &conn, &quarantine, sql).await
            })
            .expect_err(sql);
        assert_eq!(error.error_class, ErrorClass::ForbiddenStatement, "{sql}");
        assert!(quarantine.lock().unwrap().is_none(), "{sql}");
        error.message
    };
    let package = semantic_row(&[
        ("OWNER", None),
        ("NAME", Some("PKG")),
        ("KIND", Some("PACKAGE")),
    ]);
    let wide: Vec<_> = (0..2_000).map(|n| format!("s.column_{n:04}")).collect();
    let wide = format!("INSERT INTO ta SELECT {} FROM tb s", wide.join(","));
    for (sql, answer, parts) in [
        (
            "UPDATE ta SET id = fx WHERE n = 1",
            Ok(vec![visible_function("FX")]),
            [
                "FX can be a function",
                "qualify it with its table name or alias",
                "write it with parentheses",
            ],
        ),
        (
            "UPDATE ta SET id = pkg.fx WHERE n = 1",
            Ok(vec![package]),
            [
                "PKG.FX can be a function",
                "use a table alias that is not the name of a schema or package",
                "write it with parentheses",
            ],
        ),
        (
            "UPDATE ta SET id = substring('1', '1') WHERE n = 1",
            Ok(vec![visible_function("SUBSTRING")]),
            [
                "SUBSTRING is the name of a function",
                "Use another function",
                "pass the value as a bind",
            ],
        ),
        (
            "INSERT INTO ta SELECT * FROM app.fx(1)",
            Ok(Vec::new()),
            [
                "the effects of APP.FX cannot be checked",
                "called as a table function or as a method",
                "Pass the values as binds",
            ],
        ),
        (
            "UPDATE ta SET id = ÿx WHERE n = 1",
            Ok(Vec::new()),
            [
                "ŸX has letters whose uppercase differs between databases",
                "it is not clear which name Oracle looks up",
                "Write it in double quotes, exactly as the catalog has it",
            ],
        ),
        (
            "UPDATE ta SET id = fx@lnk WHERE n = 1",
            Ok(Vec::new()),
            [
                "FX is called over a database link",
                "cannot be proven",
                "Pass the value as a bind",
            ],
        ),
        (
            "UPDATE ta SET id = 2 WHERE n = 1",
            Err(DbError::Query("ORA-00942: no catalog".into())),
            [
                "the catalog could not be read",
                "not proven",
                "SYS.ALL_OBJECTS and SYS.ALL_SYNONYMS",
            ],
        ),
        (
            wide.as_str(),
            Ok(Vec::new()),
            ["too many names", "split it", "smaller statements"],
        ),
    ] {
        let message = refusal(sql, answer);
        for part in parts {
            assert!(message.contains(part), "{message}");
        }
    }
}
