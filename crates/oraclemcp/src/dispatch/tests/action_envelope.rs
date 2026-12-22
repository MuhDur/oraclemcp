use super::*;

const UPDATE: &str = "UPDATE employees SET name = :1 WHERE employee_id = :2";

fn dispatcher() -> (OracleDispatcher, Arc<ExecState>) {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("action-envelope-test".to_owned()),
        read_write_level(),
    );
    (dispatcher, state)
}

fn confirm(dispatcher: &OracleDispatcher, args: Value) -> String {
    dispatcher
        .dispatch("oracle_preview_sql", args)
        .expect("preview")
        .pointer("/execute_confirmation/confirm")
        .and_then(Value::as_str)
        .expect("confirmation")
        .to_owned()
}

#[test]
fn elevated_dml_and_ddl_confirmations_bind_the_execution_identity() {
    for (level, sql) in [
        (
            "READ_WRITE",
            "UPDATE employees SET name = name WHERE employee_id = 100",
        ),
        ("DDL", "CREATE TABLE APP.LADDER_FACT_T (ID NUMBER)"),
    ] {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(state.clone())),
            Some("identity".into()),
            SessionLevelState::new(OperatingLevel::Ddl, false),
        )
        .with_auditor(super::audit_wiring::auditor_with_sink().0);
        let elevation = dispatcher
            .dispatch("oracle_set_session_level", json!({"level":level}))
            .unwrap();
        let elevated = dispatcher
            .dispatch(
                "oracle_set_session_level",
                json!({
                    "level":level, "execute":true, "confirm": elevation["confirmation"]["confirm"]
                }),
            )
            .unwrap();
        assert_eq!(elevated["session"]["current_level"], level);
        assert!(
            state
                .queried
                .lock()
                .unwrap()
                .iter()
                .all(|q| q != CatalogQueryId::ExecutionIdentity.spec().sql)
        );
        let identity = execution_identity_row;
        let observe = |rows| {
            state
                .impact_catalog_reads
                .lock()
                .unwrap()
                .insert(CatalogQueryId::ExecutionIdentity.spec().sql, Ok(rows));
        };
        observe(vec![identity("1", "2", "free", "1")]);
        let confirm = confirm(&dispatcher, json!({"sql":sql, "commit":true}));
        let apply = || {
            dispatcher.dispatch(
                "oracle_execute",
                json!({"sql":sql, "commit":true, "confirm":confirm}),
            )
        };
        for changed in [
            identity("3", "2", "free", "1"),
            identity("1", "3", "free", "1"),
            identity("1", "2", "peer", "1"),
            identity("1", "2", "free", "2"),
        ] {
            observe(vec![changed]);
            state.queried.lock().unwrap().clear();
            let error = apply().expect_err("physical destination changed");
            assert_eq!(
                state.queried.lock().unwrap().as_slice(),
                [CatalogQueryId::ExecutionIdentity.spec().sql]
            );
            assert_eq!(
                error.error_class,
                ErrorClass::RepreviewRequired,
                "{level}: {error:?}"
            );
            assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
            assert!(state.executed.lock().unwrap().is_empty());
            assert_eq!(state.commits.load(Ordering::SeqCst), 0);
        }
        observe(Vec::new());
        state.queried.lock().unwrap().clear();
        let error = apply().expect_err("identity unavailable");
        assert_eq!(
            state.queried.lock().unwrap().as_slice(),
            [CatalogQueryId::ExecutionIdentity.spec().sql]
        );
        assert_eq!(
            error.error_class,
            ErrorClass::ImpactDecisiveUnavailable,
            "{error:?}"
        );
        assert_eq!(error.impact_decisive.unwrap().field, "execution_identity");
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        assert!(state.executed.lock().unwrap().is_empty());
        observe(vec![identity("1", "2", "free", "1")]);
        assert_eq!(apply().unwrap()["executed"], true);
        assert_eq!(state.executed.lock().unwrap().len(), 1);
    }
}

#[test]
fn scoped_target_refuses_missing_execution_identity_before_target_reads() {
    RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let state = Arc::new(ExecState::default());
            let conn = ExecRecordingMock::new(state.clone());
            let target = ResolvedObject {
                owner: "APP".into(),
                name: "ORDERS".into(),
                kind: CatalogObjectKind::Table,
                container: None,
                member: None,
                overloads: Vec::new(),
                quote_exact: true,
                synonym_chain: Vec::new(),
                db_link: None,
                identity: oraclemcp_guard::resolver::ResolvedIdentity {
                    object_id: 88,
                    edition: None,
                },
            };
            state
                .impact_catalog_reads
                .lock()
                .unwrap()
                .insert(CatalogQueryId::ExecutionIdentity.spec().sql, Ok(vec![]));
            let verbs = oraclemcp_guard::GrantVerbs::parse(&["UPDATE"]).unwrap();
            let cols =
                std::collections::BTreeSet::from([
                    oraclemcp_guard::ColumnIdent::new("STATUS").unwrap()
                ]);
            let error = scoped_grant_exec::collect_target(&cx, &conn, &target, &verbs, &cols)
                .await
                .expect_err("missing final physical identity");
            assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
            assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
            assert_eq!(error.impact_decisive.unwrap().field, "execution_identity");
            assert_eq!(
                state.queried.lock().unwrap().as_slice(),
                [CatalogQueryId::ExecutionIdentity.spec().sql]
            );
        });
}

#[test]
fn unavailable_numeric_identity_still_binds_documented_session_attributes() {
    let state = Arc::new(ExecState::default());
    let dispatcher = masked_count_preview(&state);
    let names = |pdb| {
        semantic_row(&[
            ("DBID", None),
            ("CON_DBID", None),
            ("DB_UNIQUE_NAME", Some("FREE")),
            ("CON_ID", Some("3")),
            ("CON_NAME", Some(pdb)),
            ("INSTANCE_NAME", Some("free")),
            ("INSTANCE_NUMBER", Some("1")),
        ])
    };
    {
        let mut reads = state.impact_catalog_reads.lock().unwrap();
        reads.insert(
            CatalogQueryId::ExecutionIdentity.spec().sql,
            Err(DbError::ServerQuery(
                "ORA-00904: numeric identity function unavailable".into(),
            )),
        );
        reads.insert(
            CatalogQueryId::PdbIdentity.spec().sql,
            Err(DbError::ServerQuery(
                "ORA-00942: table or view does not exist".into(),
            )),
        );
        reads.insert(
            CatalogQueryId::ExecutionIdentityNames.spec().sql,
            Ok(vec![names("A")]),
        );
    }
    let mut args = json!({"sql":"UPDATE APP.T SET C=1 WHERE ID=1","commit":true});
    let preview = dispatcher
        .dispatch("oracle_preview_sql", args.clone())
        .unwrap();
    assert_eq!(
        preview.pointer("/impact/binding/observations/statuses/numeric_execution_identity"),
        Some(&json!({"status":"unavailable","reason":"catalog_unavailable"}))
    );
    args["confirm"] = preview["execute_confirmation"]["confirm"].clone();
    assert!(args["confirm"].is_string());
    let set = |pdb| {
        state.impact_catalog_reads.lock().unwrap().insert(
            CatalogQueryId::ExecutionIdentityNames.spec().sql,
            Ok(vec![names(pdb)]),
        )
    };
    set("B");
    state.queried.lock().unwrap().clear();
    let error = dispatcher
        .dispatch("oracle_execute", args.clone())
        .unwrap_err();
    assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    assert_eq!(
        state.queried.lock().unwrap().as_slice(),
        [
            CatalogQueryId::ExecutionIdentity.spec().sql,
            CatalogQueryId::ExecutionIdentityNames.spec().sql
        ]
    );
    assert!(state.writes_at_query_count.lock().unwrap().is_empty());
    set("A");
    assert_eq!(
        dispatcher.dispatch("oracle_execute", args).unwrap()["executed"],
        true
    );
}

#[test]
fn no_dictionary_identity_precedes_count_mutation_and_commit() {
    let state = Arc::new(ExecState::default());
    let dispatcher = masked_count_preview(&state);
    state.impact_catalog_reads.lock().unwrap().insert(
        CatalogQueryId::PdbIdentity.spec().sql,
        Err(DbError::ServerQuery(
            "ORA-00942: table or view does not exist".into(),
        )),
    );
    let mut args = json!({"sql":"UPDATE APP.T SET C=1 WHERE ID=1","commit":true});
    args["confirm"] = json!(preview_confirm_with_args(&dispatcher, args.clone()));
    state.queried.lock().unwrap().clear();
    state.writes_at_query_count.lock().unwrap().clear();
    assert_eq!(
        dispatcher.dispatch("oracle_execute", args).unwrap()["executed"],
        true
    );
    let reads = state.queried.lock().unwrap();
    assert_eq!(
        reads.first().map(String::as_str),
        Some(CatalogQueryId::ExecutionIdentity.spec().sql)
    );
    let count = reads
        .iter()
        .position(|q| q.contains("impact_probe") && q.contains("SELECT COUNT(*)"))
        .expect("target COUNT");
    let last_identity = reads
        .iter()
        .rposition(|q| q == CatalogQueryId::ExecutionIdentity.spec().sql)
        .unwrap();
    let writes = state.writes_at_query_count.lock().unwrap();
    assert!(
        matches!(writes.as_slice(), [("execute", sent), ("commit", committed)] if count < last_identity && last_identity < *sent && sent <= committed),
        "{writes:?}"
    );
}

#[test]
fn governed_drop_preview_token_refuses_a_recompiled_platform_trigger() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("drop".into()),
        admin_level(),
    );
    let trigger = semantic_row(&[
        ("OWNER", Some("SYS")),
        ("TRIGGER_NAME", Some("DDL_TR")),
        ("TABLE_OWNER", None),
        ("BASE_OBJECT_TYPE", Some("DATABASE")),
        ("TRIGGER_TYPE", Some("AFTER EVENT")),
        ("TRIGGERING_EVENT", Some("DROP")),
        ("STATUS", Some("ENABLED")),
        ("ACTION_TYPE", Some("PL/SQL")),
        ("WHEN_CLAUSE", None),
        ("CROSSEDITION", Some("NO")),
    ]);
    state
        .impact_catalog_reads
        .lock()
        .unwrap()
        .insert(CatalogQueryId::DdlTriggers.spec().sql, Ok(vec![trigger]));
    let stamp = |time| {
        state.impact_catalog_reads.lock().unwrap().insert(
            CatalogQueryId::DdlDropTriggerIdentity.spec().sql,
            Ok(vec![semantic_row(&[
                ("OWNER", Some("SYS")),
                ("OBJECT_NAME", Some("DDL_TR")),
                ("OBJECT_ID", Some("42")),
                ("LAST_DDL_TIME", Some(time)),
                ("STATUS", Some("VALID")),
                ("ORACLE_MAINTAINED", Some("Y")),
            ])]),
        );
    };
    stamp("2026-10-31T12:00:00");
    let sql = "DROP TABLE APP.T";
    let token = confirm(&dispatcher, json!({"sql":sql, "commit":true}));
    stamp("2026-10-31T12:00:01");
    let refused = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":sql, "commit":true, "confirm":token}),
        )
        .unwrap_err();
    assert_eq!(
        refused.error_class,
        ErrorClass::RepreviewRequired,
        "{refused:?}"
    );
    assert_eq!(
        refused.statement_outcome,
        Some(StatementOutcome::NotStarted)
    );
    assert!(
        executed_statements(&state)
            .iter()
            .all(|sent| !sent.contains(sql))
    );
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn create_routine_preview_confirms_only_one_complete_unit() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("routine-preview".to_owned()),
        admin_level(),
    );
    for sql in [
        "CREATE OR REPLACE PROCEDURE APP.P IS BEGIN NULL; END;",
        "CREATE OR REPLACE FUNCTION APP.F RETURN NUMBER IS BEGIN RETURN 1; END;",
    ] {
        let preview = dispatcher
            .dispatch("oracle_preview_sql", json!({"sql": sql, "commit": true}))
            .unwrap_or_else(|error| panic!("{sql}: {error:?}"));
        assert!(
            preview
                .pointer("/execute_confirmation/confirm")
                .and_then(Value::as_str)
                .is_some_and(|token| !token.is_empty()),
            "{sql}: {preview}"
        );
        let facts = &preview["impact"]["binding"]["decisive"];
        assert_eq!(facts["compile_parse_closure_digest"]["status"], "computed");
        assert_eq!(
            facts["action_fields"]["ddl_effect_closure"]["status"],
            "computed"
        );
    }
    for sql in [
        "CREATE OR REPLACE PROCEDURE APP.P IS BEGIN NULL; END IF; END;",
        "CREATE OR REPLACE PROCEDURE APP.P IS BEGIN NULL; END; SELECT 1 FROM SYS.DUAL",
    ] {
        let preview = dispatcher
            .dispatch("oracle_preview_sql", json!({"sql": sql, "commit": true}))
            .expect("guarded preview returns its refusal");
        assert_eq!(preview["gate_decision"], "blocked", "{sql}");
        assert!(preview["execute_confirmation"].is_null(), "{sql}");
    }
    assert!(state.executed.lock().unwrap().is_empty());
}

#[test]
fn operator_edition_promotion_refuses_missing_manifest_before_execution() {
    let config = OracleMcpConfig::from_toml_str(
        "[[profiles]]\nname='edition-work'\nconnect_string='localhost:1521/fake'\nmax_level='ADMIN'\nedition_change_requests=true",
    )
    .unwrap();
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("edition-work".into()),
        admin_level(),
    )
    .with_profile_drain_state(ProfileDrainState::from_config(config));
    let error = dispatcher
        .dispatch(
            oraclemcp_core::server::OPERATOR_EDITION_INTERNAL_DISPATCH,
            json!({"profile":"edition-work","edition":"SYNTHETIC_CHILD"}),
        )
        .expect_err("promotion needs a complete manifest");
    assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    let detail = error.impact_decisive.unwrap();
    assert_eq!(detail.field, "edition_manifest");
    assert_eq!(detail.reason, "missing");
    assert!(state.executed.lock().unwrap().is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

#[test]
fn default_ddl_preview_refuses_a_timed_out_dependency_read() {
    use oraclemcp_error::OracleRetryAction::{ReconnectThenRetry, RetrySameConnection};
    let catalog_sql = CatalogQueryId::DependentsTransitive.spec().sql;
    for retry_action in [RetrySameConnection, ReconnectThenRetry] {
        let state = Arc::new(ExecState::default());
        state.impact_catalog_reads.lock().unwrap().insert(
            catalog_sql,
            Err(DbError::CallTimeout {
                operation: "dependency read".to_owned(),
                retry_action,
            }),
        );
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("ddl-timeout".into()),
            ddl_level(),
        );
        let error = dispatcher
            .dispatch(
                "oracle_preview_sql",
                json!({
                    "sql": "ALTER TABLE APP.T ADD N NUMBER", "commit": true
                }),
            )
            .expect_err("a timed-out dependency read cannot mint a DDL confirmation");
        assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        let detail = error.impact_decisive.unwrap();
        assert_eq!(
            (detail.field.as_str(), detail.reason.as_str()),
            ("dependents", "timeout")
        );
        assert!(
            state
                .queried
                .lock()
                .unwrap()
                .iter()
                .any(|sql| sql == catalog_sql)
        );
        assert!(state.executed.lock().unwrap().is_empty());
        assert_eq!(state.commits.load(Ordering::SeqCst), 0);
        assert_eq!(
            dispatcher.quarantine.lock().unwrap().is_some(),
            retry_action == ReconnectThenRetry
        );
    }
}

#[test]
fn mutation_catalog_refusal_names_only_failed_reads() {
    let fk = CatalogQueryId::MutationForeignKeys;
    let fga = CatalogQueryId::MutationFgaPolicies;
    let redaction = CatalogQueryId::ReadRedactionPolicies;
    let options = CatalogQueryId::RedactionInstallationEvidence;
    for denied in [
        vec![fk],
        vec![fga],
        vec![fk, fga],
        vec![redaction],
        vec![options],
        vec![fk, fga, options, redaction],
        vec![CatalogQueryId::MutationRasPolicies],
        vec![CatalogQueryId::MutationMvLogs],
    ] {
        let (dispatcher, state) = dispatcher();
        state.impact_catalog_reads.lock().unwrap().extend([
            (
                options.spec().sql,
                Ok(vec![semantic_row(&[("DATA_REDACTION", Some("TRUE"))])]),
            ),
            (redaction.spec().sql, Ok(Vec::new())),
        ]);
        for id in &denied {
            state.impact_catalog_reads.lock().unwrap().insert(
                id.spec().sql,
                Err(DbError::ServerQuery(
                    "ORA-00942: table or view does not exist".into(),
                )),
            );
        }
        let error = dispatcher
            .dispatch(
                "oracle_preview_sql",
                json!({
                    "sql": UPDATE, "binds": ["new", 1]
                }),
            )
            .expect_err("missing decisive catalog read");
        assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        let detail = error.impact_decisive.as_ref().unwrap();
        assert_eq!(detail.field, "mutation_effect_closure");
        assert_eq!(detail.reason, "catalog_unavailable");
        assert_eq!(
            error.message.contains("SYS.DBA_CONSTRAINTS"),
            denied.contains(&fk)
        );
        assert_eq!(
            error.message.contains("SYS.DBA_CONS_COLUMNS"),
            denied.contains(&fk)
        );
        assert_eq!(
            error.message.contains("SYS.ALL_AUDIT_POLICIES"),
            denied.contains(&fga)
        );
        if denied.contains(&redaction) {
            assert!(
                error.message.contains("SYS.REDACTION_POLICIES) ORA-00942"),
                "{error:?}"
            );
        }
        for (view, query) in [
            ("SYS.REDACTION_POLICIES", redaction),
            ("SYS.V_$OPTION", options),
            (
                "SYS.ALL_XS_APPLIED_POLICIES",
                CatalogQueryId::MutationRasPolicies,
            ),
        ] {
            assert_eq!(
                error.message.contains(view),
                denied.contains(&query),
                "{error:?}"
            );
        }
        assert_eq!(
            error
                .next_steps
                .iter()
                .any(|s| s.contains("SELECT ANY DICTIONARY")),
            !denied.contains(&CatalogQueryId::MutationMvLogs)
        );
        assert!(state.executed.lock().unwrap().is_empty());
    }
}

#[test]
fn write_preview_rows_accept_either_scn_source_and_refuse_without_one() {
    let package = CatalogQueryId::CurrentScn.spec().sql;
    let dictionary = CatalogQueryId::DmlRowsCurrentScn.spec().sql;
    for (has_package, has_dictionary) in [(true, false), (false, true), (false, false)] {
        let (dispatcher, state) = dispatcher();
        let scn = Ok(vec![semantic_row(&[("OBSERVED_SCN", Some("4242"))])]);
        let mut reads = state.impact_catalog_reads.lock().unwrap();
        reads.insert(
            package,
            if has_package {
                scn.clone()
            } else {
                Err(DbError::Query("ORA-00904: invalid identifier".into()))
            },
        );
        reads.insert(
            dictionary,
            if has_dictionary {
                scn
            } else {
                Err(DbError::Query(
                    "ORA-00942: table or view does not exist".into(),
                ))
            },
        );
        drop(reads);
        let preview = dispatcher.dispatch(
            "oracle_preview_sql",
            json!({
                "sql": UPDATE, "binds": ["Ada", 7], "commit": true
            }),
        );
        let queried = state.queried.lock().unwrap();
        let sources: Vec<_> = queried
            .iter()
            .map(String::as_str)
            .filter(|&sql| sql == package || sql == dictionary)
            .collect();
        let counts = queried
            .iter()
            .filter(|sql| sql.contains("impact_probe") && sql.contains("COUNT(*)"))
            .count();
        if has_package || has_dictionary {
            let result = preview.unwrap();
            assert!(result["execute_confirmation"]["confirm"].is_string());
            assert_eq!(
                result.pointer("/impact/binding/decisive/action_fields/rows/status"),
                Some(&json!("computed"))
            );
            assert_eq!(counts, 1);
            assert_eq!(
                sources,
                if has_package {
                    vec![package, package]
                } else {
                    vec![package, dictionary, package, dictionary]
                }
            );
        } else {
            let refusal = preview.unwrap_err();
            assert_eq!(refusal.error_class, ErrorClass::ImpactDecisiveUnavailable);
            assert_eq!(
                refusal.statement_outcome,
                Some(StatementOutcome::NotStarted)
            );
            let detail = refusal.impact_decisive.unwrap();
            assert_eq!(
                (detail.field.as_str(), detail.reason.as_str()),
                ("rows", "flashback_capability_unavailable")
            );
            let guidance = refusal.next_steps.join(" ");
            assert!(
                guidance.contains("EXECUTE ON SYS.DBMS_FLASHBACK")
                    && guidance.contains("SELECT ON SYS.V_$DATABASE")
            );
            assert_eq!(sources, [package, dictionary]);
            assert_eq!(counts, 0);
        }
        assert!(state.executed.lock().unwrap().is_empty());
    }
}

fn assert_malformed_scn_refuses(rows: Vec<OracleRow>, malformed_package: bool) {
    let package = CatalogQueryId::CurrentScn.spec().sql;
    let dictionary = CatalogQueryId::DmlRowsCurrentScn.spec().sql;
    let (dispatcher, state) = dispatcher();
    let mut reads = state.impact_catalog_reads.lock().unwrap();
    let expected = if malformed_package {
        reads.insert(package, Ok(rows));
        reads.insert(
            dictionary,
            Ok(vec![semantic_row(&[("OBSERVED_SCN", Some("4242"))])]),
        );
        vec![package]
    } else {
        reads.insert(
            package,
            Err(DbError::Query("ORA-00904: invalid identifier".into())),
        );
        reads.insert(dictionary, Ok(rows));
        vec![package, dictionary]
    };
    drop(reads);
    let response = dispatcher.dispatch(
        "oracle_preview_sql",
        json!({
            "sql": UPDATE, "binds": ["Ada", 7], "commit": true
        }),
    );
    let queries = state.queried.lock().unwrap();
    let sources: Vec<_> = queries
        .iter()
        .map(String::as_str)
        .filter(|&sql| sql == package || sql == dictionary)
        .collect();
    assert_eq!(sources, expected);
    assert!(
        !queries
            .iter()
            .any(|sql| sql.contains("impact_probe") && sql.contains("COUNT(*)"))
    );
    assert!(state.executed.lock().unwrap().is_empty());
    let refusal = response.expect_err("malformed SCN must refuse the preview");
    assert_eq!(refusal.error_class, ErrorClass::ImpactDecisiveUnavailable);
    assert_eq!(
        refusal.statement_outcome,
        Some(StatementOutcome::NotStarted)
    );
    let detail = refusal.impact_decisive.unwrap();
    assert_eq!(
        (detail.field.as_str(), detail.reason.as_str()),
        ("rows", "catalog_unavailable")
    );
}

#[test]
fn write_preview_scn_refuses_multiple_numeric_rows() {
    let row = semantic_row(&[("OBSERVED_SCN", Some("4242"))]);
    for package in [true, false] {
        assert_malformed_scn_refuses(vec![row.clone(), row.clone()], package);
    }
}

#[test]
fn write_preview_scn_refuses_malformed_result_as_data() {
    let row = |value| semantic_row(&[("OBSERVED_SCN", value)]);
    let mut prefix = row(Some("12"));
    prefix.columns[0].1.source_length = Some(3);
    for rows in [
        vec![row(Some("ORA-00904: invalid SCN cell"))],
        vec![],
        vec![row(None)],
        vec![row(Some("0"))],
        vec![row(Some("+1"))],
        vec![row(Some("18446744073709551616"))],
        vec![prefix],
        vec![semantic_row(&[("WRONG_COLUMN", Some("4242"))])],
        vec![semantic_row(&[
            ("OBSERVED_SCN", Some("4242")),
            ("EXTRA", Some("1")),
        ])],
    ] {
        for package in [true, false] {
            assert_malformed_scn_refuses(rows.clone(), package);
        }
    }
}

fn assert_repreview(dispatcher: &OracleDispatcher, state: &ExecState, args: Value) {
    let before = state.executed.lock().expect("executed mutex").len();
    let error = dispatcher
        .dispatch("oracle_execute", args)
        .expect_err("different execution envelope must be refused");
    assert_eq!(
        error.error_class,
        ErrorClass::RepreviewRequired,
        "{error:?}"
    );
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    assert_eq!(state.executed.lock().expect("executed mutex").len(), before);
}

#[test]
fn envelope_matching_sql_and_binds_executes() {
    let (dispatcher, state) = dispatcher();
    let token = confirm(
        &dispatcher,
        json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true}),
    );
    let result = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true, "confirm": token}),
        )
        .expect("identical envelope executes");
    assert_eq!(result["executed"], true);
    assert_eq!(state.executed.lock().expect("executed mutex").len(), 1);
}

#[test]
fn execute_refuses_invalid_confirmation_before_any_database_read() {
    let (dispatcher, state) = dispatcher();
    let (auditor, sink) = qa85_terminal_boundaries::auditor_with_sink();
    let dispatcher = dispatcher.with_auditor(auditor);
    let args = json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true});
    let counts = || {
        (
            state.queried.lock().unwrap().len(),
            state.describe_calls.load(Ordering::SeqCst),
            state.executed.lock().unwrap().len(),
            state.commits.load(Ordering::SeqCst),
            state.rollbacks.load(Ordering::SeqCst),
        )
    };
    let refused_in = |tool: &str, request, class, context| {
        let before = counts();
        let offset = sink.records().len();
        let error = dispatcher
            .dispatch_with_context(tool, request, context)
            .expect_err("local refusal");
        assert_eq!(error.error_class, class, "{error:?}");
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        assert_eq!(counts(), before, "refusal touched the database");
        assert!(
            sink.records()[offset..]
                .iter()
                .all(|record| record.tool != "impact_probe"
                    && record.decision != oraclemcp_audit::AuditDecision::Allowed
                    && record.outcome != oraclemcp_audit::AuditOutcome::Succeeded)
        );
    };
    let refused =
        |tool: &str, request, class| refused_in(tool, request, class, DispatchContext::default());
    refused(
        "oracle_execute",
        args.clone(),
        ErrorClass::ChallengeRequired,
    );
    let mut request = args.clone();
    request["confirm"] = json!("invalid-unit-confirmation");
    refused(
        "oracle_execute",
        request.clone(),
        ErrorClass::ChallengeRequired,
    );
    let token = confirm(&dispatcher, args.clone());
    let mut invalid_signature = token.clone();
    let last = invalid_signature.pop().unwrap();
    invalid_signature.push(if last == 'a' { 'b' } else { 'a' });
    request["confirm"] = json!(invalid_signature);
    refused(
        "oracle_execute",
        request.clone(),
        ErrorClass::ChallengeRequired,
    );
    request["confirm"] = json!(token);
    refused_in(
        "oracle_execute",
        request.clone(),
        ErrorClass::ChallengeRequired,
        DispatchContext::default().with_http_session_id("other-session"),
    );
    let mut changed = request.clone();
    changed["binds"] = json!(["Ada", 8]);
    refused("oracle_execute", changed, ErrorClass::RepreviewRequired);
    let mut different_statement = request.clone();
    different_statement["sql"] = json!(format!("{UPDATE} "));
    refused(
        "oracle_execute",
        different_statement,
        ErrorClass::RepreviewRequired,
    );
    let probes = || {
        state
            .queried
            .lock()
            .unwrap()
            .iter()
            .filter(|sql| {
                sql.contains("tool=impact_probe")
                    && sql.to_ascii_uppercase().contains("SELECT COUNT(*)")
            })
            .count()
    };
    assert_eq!(probes(), 1, "preview must count once");
    let applied = dispatcher
        .dispatch("oracle_execute", request.clone())
        .unwrap();
    assert_eq!(applied["committed"], true);
    assert_eq!(probes(), 2, "valid apply must recollect the count");
    refused("oracle_execute", request, ErrorClass::ChallengeRequired);
    refused(
        "execute_approved",
        json!({"token":token, "binds":["Ada",7], "commit":true}),
        ErrorClass::ChallengeRequired,
    );
}

#[test]
fn wrapper_rollback_default_authenticates_the_original_envelope_before_reads() {
    let (dispatcher, state) = dispatcher();
    let preview = |commit| {
        confirm(
            &dispatcher,
            json!({"sql":UPDATE, "binds":["Ada",7], "commit":commit}),
        )
    };
    let counts = || {
        (
            state.queried.lock().unwrap().len(),
            state.describe_calls.load(Ordering::SeqCst),
            state.executed.lock().unwrap().len(),
            state.commits.load(Ordering::SeqCst),
        )
    };
    let token = preview(true);
    let args = json!({"token":token, "binds":["Ada",7]});
    let before = counts();
    {
        let locked = dispatcher.state.try_lock().unwrap();
        let checked = dispatcher
            .checked_execute_args(
                &locked,
                DispatchContext::default(),
                "execute_approved",
                &args,
                &std::cell::Cell::new(false),
            )
            .unwrap()
            .unwrap();
        assert!(checked.approval.is_some());
        assert!(checked.request.rollback_from_commit_preview && !checked.request.commit);
    }
    assert_eq!(counts(), before);
    let mut different = args.clone();
    different["binds"] = json!(["different", 7]);
    let error = dispatcher
        .dispatch("execute_approved", different)
        .unwrap_err();
    assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(counts(), before);
    let out = dispatcher.dispatch("execute_approved", args).unwrap();
    assert_eq!(
        (out["rolled_back"].as_bool(), out["committed"].as_bool()),
        (Some(true), Some(false))
    );
    let before = counts();
    let replay = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":UPDATE,"commit":true,"confirm":token,"binds":["Ada",7]}),
        )
        .unwrap_err();
    assert_eq!(replay.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(counts(), before);
    let rollback = preview(false);
    let before = counts();
    let escalation = dispatcher
        .dispatch(
            "execute_approved",
            json!({"token":rollback,"commit":true,"binds":["Ada",7]}),
        )
        .unwrap_err();
    assert_eq!(escalation.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(counts(), before);
}

#[test]
fn deploy_ddl_checks_confirmation_before_cold_schema_discovery() {
    let generic = "ALTER TABLE emp_stage ADD (id NUMBER)";
    let typed = "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual";
    let sources =
        std::iter::once(generic).chain(cfg!(feature = "plsql-intelligence").then_some(typed));
    for sql in sources {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(state.clone())),
            Some("deploy-preflight".into()),
            ddl_level(),
        );
        let counts = || {
            (
                state.queried.lock().unwrap().len(),
                state.describe_calls.load(Ordering::SeqCst),
                state.executed.lock().unwrap().len(),
                state.commits.load(Ordering::SeqCst),
                state.rollbacks.load(Ordering::SeqCst),
                state.call_timeout_sets.lock().unwrap().len(),
            )
        };
        let refuse = |arguments, class| {
            // A configured policy on a cold lane ordinarily calls describe.
            dispatcher.set_sql_policy(Some(sql_policy(vec![]))).unwrap();
            dispatcher.state.try_lock().unwrap().current_schema = None;
            let before = counts();
            let err = dispatcher.dispatch("deploy_ddl", arguments).unwrap_err();
            assert_eq!(counts(), before, "refusal on {sql} touched the database");
            assert_eq!(err.error_class, class, "{err:?}");
            assert_eq!(err.statement_outcome, Some(StatementOutcome::NotStarted));
            assert!(
                dispatcher
                    .state
                    .try_lock()
                    .unwrap()
                    .current_schema
                    .is_none()
            );
            dispatcher.set_sql_policy(None).unwrap();
        };
        if sql == generic {
            let dml = "UPDATE employees SET name = 'Ada' WHERE employee_id = 7";
            let grant = confirm(
                &dispatcher,
                json!({"sql":dml,"commit":true,"timeout_seconds":2}),
            );
            refuse(
                json!({"ddl":dml,"execute":true,"confirm":grant,"timeout_seconds":2}),
                ErrorClass::RepreviewRequired,
            );
        }
        let args = json!({"ddl":sql,"execute":true,"timeout_seconds":2});
        refuse(args.clone(), ErrorClass::ChallengeRequired);
        let mut apply = args.clone();
        apply["confirm"] = json!("invalid-confirmation");
        refuse(apply.clone(), ErrorClass::ChallengeRequired);
        let preview = dispatcher
            .dispatch("deploy_ddl", json!({"ddl":sql,"timeout_seconds":2}))
            .unwrap();
        apply["confirm"] = preview["confirmation"]["confirm"].clone();
        assert!(
            apply["confirm"].is_string(),
            "no preview confirmation for {sql}"
        );
        let mut changed = apply.clone();
        changed["timeout_seconds"] = json!(3);
        refuse(changed, ErrorClass::RepreviewRequired);
        assert_eq!(
            dispatcher.dispatch("deploy_ddl", apply.clone()).unwrap()["applied"],
            true
        );
        refuse(apply, ErrorClass::ChallengeRequired);
    }
}

#[test]
fn envelope_commit_flip_repreview_required() {
    let (dispatcher, state) = dispatcher();
    let token = confirm(&dispatcher, json!({"sql": UPDATE, "binds": ["Ada", 7]}));
    assert_repreview(
        &dispatcher,
        &state,
        json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true, "confirm": token}),
    );
}

#[test]
fn envelope_hold_flip_repreview_required() {
    let (dispatcher, state) = dispatcher();
    dispatcher
        .dispatch("oracle_checkpoint", json!({"name": "before_hold"}))
        .expect("checkpoint opens reversible workspace");
    let token = confirm(&dispatcher, json!({"sql": UPDATE, "binds": ["Ada", 7]}));
    assert_repreview(
        &dispatcher,
        &state,
        json!({"sql": UPDATE, "binds": ["Ada", 7], "hold": true, "confirm": token}),
    );
}

#[test]
fn envelope_bind_value_change_repreview_required() {
    let (dispatcher, state) = dispatcher();
    let token = confirm(
        &dispatcher,
        json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true}),
    );
    assert_repreview(
        &dispatcher,
        &state,
        json!({"sql": UPDATE, "binds": ["Ada", 8], "commit": true, "confirm": token}),
    );
}

#[test]
fn envelope_bind_type_change_repreview_required() {
    let (dispatcher, state) = dispatcher();
    let token = confirm(
        &dispatcher,
        json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true}),
    );
    assert_repreview(
        &dispatcher,
        &state,
        json!({"sql": UPDATE, "binds": ["Ada", "7"], "commit": true, "confirm": token}),
    );
}

#[test]
fn envelope_sql_swap_repreview_required() {
    let (dispatcher, state) = dispatcher();
    let token = confirm(
        &dispatcher,
        json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true}),
    );
    assert_repreview(
        &dispatcher,
        &state,
        json!({"sql": "UPDATE employees SET name = :1 WHERE employee_id = :2 AND active = 1", "binds": ["Ada", 7], "commit": true, "confirm": token}),
    );
}

#[test]
fn envelope_output_caps_change_repreview_required() {
    let (dispatcher, state) = dispatcher();
    let token = confirm(
        &dispatcher,
        json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true, "dbms_output_max_lines": 50}),
    );
    assert_repreview(
        &dispatcher,
        &state,
        json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true, "dbms_output_max_lines": 51, "confirm": token}),
    );
}

#[test]
fn envelope_action_kind_mismatch_refused() {
    let sql = "CREATE OR REPLACE VIEW app.v AS SELECT 1 n FROM dual";
    let grants = ExecGrantStore::new();
    let binding = ExecGrantBinding::new("session", "lane", "subject", 1);
    let preview_material = ddl_action_material(sql, ActionKind::CreateOrReplace, None);
    let preview_binding = unit_approval_binding(
        &preview_material,
        ImpactGenerations {
            profile: 1,
            lane: 1,
        },
    );
    let preview_material =
        oraclemcp_guard::GrantMaterial::new(&preview_material, &preview_binding).unwrap();
    let matrix = DecisiveMatrixContext {
        dml_rows_supported: false,
        has_ddl_event: true,
        ..Default::default()
    };
    let preview_approval = DecisiveApproval::check(
        &preview_material,
        &preview_binding,
        &ActionKind::CreateOrReplace,
        matrix,
    )
    .unwrap();
    let token = issue_confirmation_grant(
        &grants,
        &binding,
        Some("action-envelope-test"),
        &preview_approval,
        OperatingLevel::Ddl,
    );
    let apply_envelope = ddl_action_material(sql, ActionKind::ExecuteDdlAdmin, None);
    let apply_binding = unit_approval_binding(
        &apply_envelope,
        ImpactGenerations {
            profile: 1,
            lane: 1,
        },
    );
    let apply_material =
        oraclemcp_guard::GrantMaterial::new(&apply_envelope, &apply_binding).unwrap();
    let apply_approval = DecisiveApproval::check(
        &apply_material,
        &apply_binding,
        &ActionKind::ExecuteDdlAdmin,
        matrix,
    )
    .unwrap();
    let error = consume_execute_confirmation(
        &apply_approval,
        OperatingLevel::Ddl,
        Some("action-envelope-test"),
        &grants,
        &binding,
        Some(&token),
        false,
    )
    .expect_err("a token for another action kind must not execute");
    assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn envelope_cross_tool_action_kind_mismatch_refused_before_database_io() {
    let source = "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual";
    assert_engine_free_compile_counterpart(&[
        ("oracle_preview_sql", json!({"sql":source,"commit":true})),
        ("oracle_create_or_replace", json!({"source_code":source})),
    ]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn envelope_cross_tool_action_kind_mismatch_refused_before_database_io() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("action-envelope-test".to_owned()),
        ddl_level(),
    );
    let sql = "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual";
    let token = confirm(&dispatcher, json!({"sql": sql, "commit": true}));
    let error = dispatcher
        .dispatch(
            "oracle_create_or_replace",
            json!({"source_code": sql, "execute": true, "confirm": token}),
        )
        .expect_err("generic SQL approval cannot authorize a different action kind");
    assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
    assert!(state.executed.lock().expect("executed mutex").is_empty());
}

fn grant_generation(dispatcher: &OracleDispatcher) -> u64 {
    RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime")
        .block_on(async {
            let cx = Cx::current().expect("current Cx");
            dispatcher
                .state
                .lock(&cx)
                .await
                .expect("dispatcher lock")
                .grant_generation
        })
}

fn assert_alter_session_invalidates_confirmation(sql: &str) {
    let (dispatcher, state) = dispatcher();
    let old_token = confirm(
        &dispatcher,
        json!({"sql": UPDATE, "binds":["Ada",7], "commit": true}),
    );
    let alter_token = confirm(&dispatcher, json!({"sql": sql}));
    let before = grant_generation(&dispatcher);
    let result = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql": sql, "confirm": alter_token}),
        )
        .expect("allowlisted ALTER SESSION executes");
    assert_eq!(result["executed"], true);
    assert_eq!(grant_generation(&dispatcher), before + 1);
    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql": UPDATE, "binds":["Ada",7], "commit": true, "confirm": old_token}),
        )
        .expect_err("old confirmation must be invalidated");
    // ALTER SESSION revokes the old generation and clears its grants; this is
    // a revoked reference, distinct from a live grant whose facts drifted.
    assert_eq!(error.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.executed.lock().expect("executed mutex").len(), 1);
}

#[test]
fn alter_session_nls_bumps_generation_and_invalidates_confirmations() {
    assert_alter_session_invalidates_confirmation(
        "ALTER SESSION SET NLS_DATE_FORMAT = 'YYYY-MM-DD'",
    );
}

#[test]
fn alter_session_current_schema_bumps_generation() {
    assert_alter_session_invalidates_confirmation("ALTER SESSION SET CURRENT_SCHEMA = APP");
}

#[test]
fn bind_redaction_canary_absent_from_audit_and_logs() {
    use oraclemcp_audit::{
        AuditError, AuditRecord, AuditSink, Auditor, MemoryAuditSink, SigningKey,
    };
    use std::io::Write;

    struct SharedSink(Arc<MemoryAuditSink>);
    impl AuditSink for SharedSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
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

    struct LogWriter(Arc<Mutex<Vec<u8>>>);
    impl Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let canary = "OMCP_SYNTHETIC_BIND_CANARY_7F1C";
    let sink = Arc::new(MemoryAuditSink::new());
    let auditor = Arc::new(Auditor::new(
        Box::new(SharedSink(Arc::clone(&sink))),
        SigningKey::new(
            "envelope-test-key",
            b"envelope-redaction-test-key-123456".to_vec(),
        )
        .expect("valid signing key"),
    ));
    let logs = Arc::new(Mutex::new(Vec::new()));
    let logs_for_writer = Arc::clone(&logs);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || LogWriter(Arc::clone(&logs_for_writer)))
        .with_ansi(false)
        .finish();
    let _log_scope = tracing::subscriber::set_default(subscriber);
    let (dispatcher, state) = dispatcher();
    let dispatcher = dispatcher.with_auditor(auditor);
    let preview = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({"sql": UPDATE, "binds": [canary, 7], "commit": true}),
        )
        .expect("preview");
    let token = preview["execute_confirmation"]["confirm"]
        .as_str()
        .expect("confirmation");
    let result = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql": UPDATE, "binds": [canary, 7], "commit": true, "confirm": token}),
        )
        .expect("execution");
    assert_eq!(state.executed.lock().expect("executed mutex").len(), 1);
    assert!(
        !sink.records().is_empty(),
        "execution must emit an audit record"
    );
    assert!(!preview.to_string().contains(canary));
    assert!(!result.to_string().contains(canary));
    assert!(!format!("{:?}", sink.records()).contains(canary));
    assert!(
        !String::from_utf8(logs.lock().expect("log buffer").clone())
            .expect("UTF-8 logs")
            .contains(canary)
    );
}

#[test]
fn preview_strict_decoding_rejects_unknown_envelope_member() {
    let (dispatcher, state) = dispatcher();
    let error = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({"sql": UPDATE, "bind_typo": "canary"}),
        )
        .expect_err("unknown member must be refused");
    assert_eq!(error.error_class, ErrorClass::InvalidArguments);
    assert!(state.executed.lock().expect("executed mutex").is_empty());
}

/// QA85: cancellation and secondary-finalization failures at a mutation's
/// terminal boundary must never invite an unsafe retry or let a preview escape
/// its request cancellation.
mod qa85_terminal_boundaries {
    use super::*;
    use oraclemcp_audit::{
        AuditError, AuditOutcome, AuditRecord, AuditSink, Auditor, MemoryAuditSink, SigningKey,
    };
    use std::task::Poll;

    struct SharedSink(Arc<MemoryAuditSink>);

    impl AuditSink for SharedSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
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
        let auditor = Arc::new(Auditor::new(
            Box::new(SharedSink(Arc::clone(&sink))),
            SigningKey::new(
                "qa85-test-key",
                b"qa85-terminal-boundary-key-12345".to_vec(),
            )
            .expect("valid test key"),
        ));
        (auditor, sink)
    }

    struct FailAfterFirstAppendSink {
        inner: Arc<MemoryAuditSink>,
        appends: Arc<AtomicUsize>,
    }

    impl AuditSink for FailAfterFirstAppendSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            let append_index = self.appends.fetch_add(1, Ordering::SeqCst);
            if append_index > 0 {
                return Err(AuditError::Io(
                    "injected terminal audit sink failure".to_owned(),
                ));
            }
            self.inner.append(record)
        }

        fn append_with_verdict_certificate(
            &self,
            record: &AuditRecord,
            certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
        ) -> Result<(), AuditError> {
            self.inner
                .append_with_verdict_certificate(record, certificate)
        }

        fn flush(&self) -> Result<(), AuditError> {
            self.inner.flush()
        }
    }

    struct CancelOnAppendSink {
        inner: Arc<MemoryAuditSink>,
        cx: Cx,
    }

    impl AuditSink for CancelOnAppendSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.inner.append(record)?;
            self.cx.set_cancel_requested(true);
            Ok(())
        }

        fn append_with_verdict_certificate(
            &self,
            record: &AuditRecord,
            certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
        ) -> Result<(), AuditError> {
            self.inner
                .append_with_verdict_certificate(record, certificate)
        }

        fn flush(&self) -> Result<(), AuditError> {
            self.inner.flush()
        }
    }

    fn level_and_generation(dispatcher: &OracleDispatcher) -> (OperatingLevel, u64) {
        RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds")
            .block_on(async {
                let cx = Cx::current().expect("block_on installs a current Cx");
                let state = dispatcher
                    .state
                    .lock(&cx)
                    .await
                    .expect("dispatcher state lock");
                (state.level.effective_level(), state.grant_generation)
            })
    }

    #[cfg(feature = "plsql-intelligence")]
    fn assert_uncertain_ddl_preflight_aborts(case: &str, tool: &str, mut args: Value) {
        let state = Arc::new(ExecState::default());
        let intents = write_intent_log(case);
        let (auditor, sink) = auditor_with_sink();
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            ddl_level(),
        )
        .with_auditor(auditor)
        .with_write_intent_log(Arc::clone(&intents));

        let preview = dispatcher
            .dispatch(tool, args.clone())
            .unwrap_or_else(|error| panic!("{case}: preview failed: {error:?}"));
        let confirm = preview["confirmation"]["confirm"]
            .as_str()
            .unwrap_or_else(|| panic!("{case}: preview did not mint confirmation"))
            .to_owned();
        *state.describe_error.lock().expect("describe error mutex") = Some(DbError::Cancelled(
            format!("{case}: injected evidence cancellation"),
        ));
        args["execute"] = json!(true);
        args["confirm"] = json!(confirm);

        let error = match dispatcher.dispatch(tool, args) {
            Ok(value) => panic!("{case}: uncertain evidence unexpectedly applied: {value}"),
            Err(error) => error,
        };
        assert_eq!(error.error_class, ErrorClass::ConnectionFailed, "{case}");
        assert!(
            error.message.contains("unknown_discarded"),
            "{case}: {error:?}"
        );
        assert!(
            state.executed.lock().expect("exec mutex").is_empty(),
            "{case}: evidence uncertainty must stop before DDL execution"
        );
        assert!(
            sink.records().is_empty(),
            "{case}: Pending audit must not be written"
        );
        assert!(
            intents.unresolved().expect("intent snapshot").is_empty(),
            "{case}: pre-execute failure must resolve the durable intent"
        );
        let ledger = std::fs::read_to_string(intents.path().expect("intent path"))
            .expect("intent ledger is readable");
        assert!(
            ledger.contains("ABORTED_BEFORE_EXECUTE"),
            "{case}: terminal intent resolution must distinguish pre-execute abort: {ledger}"
        );
        let quarantine = dispatcher
            .connection_quarantine()
            .expect("quarantine lock")
            .expect("uncertain preflight quarantines");
        assert_eq!(quarantine.outcome, AuditOutcome::UnknownDiscarded, "{case}");
    }

    #[test]
    fn cancelled_profile_prepare_cannot_cross_switch_commit_point() {
        let candidate = Arc::new(ExecState::default());
        candidate.cancel_on_describe.store(1, Ordering::SeqCst);
        let connector_state = Arc::clone(&candidate);
        let dispatcher = OracleDispatcher::new_switchable(
            Box::new(OneRowMock),
            Some("dev".to_owned()),
            default_read_only_level(),
            Arc::new(move |_cx, _profile| {
                let state = Arc::clone(&connector_state);
                Box::pin(async move { Ok(session_bundle(ExecRecordingMock::new(state))) })
            }),
        );
        let before = level_and_generation(&dispatcher);

        let error = dispatcher
            .dispatch("oracle_switch_profile", json!({ "profile": "other" }))
            .expect_err("cancellation during candidate metadata aborts before switch commit");
        assert_eq!(error.error_class, ErrorClass::Timeout);
        assert_eq!(level_and_generation(&dispatcher), before);
        assert_eq!(candidate.describe_calls.load(Ordering::SeqCst), 1);

        let active = dispatcher
            .dispatch("oracle_connection_info", json!({}))
            .expect("old profile remains usable after aborted switch");
        assert_eq!(active["active_profile"], json!("dev"));
    }

    #[test]
    fn dropped_elevation_evidence_future_cannot_mutate_live_authority() {
        let state = Arc::new(ExecState::default());
        let (auditor, sink) = auditor_with_sink();
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            SessionLevelState::new(OperatingLevel::ReadWrite, false),
        )
        .with_auditor(auditor);
        let preview = dispatcher
            .dispatch(
                "oracle_set_session_level",
                json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
            )
            .expect("preview elevation");
        let confirm = preview["confirmation"]["confirm"]
            .as_str()
            .expect("elevation grant")
            .to_owned();
        let before = level_and_generation(&dispatcher);
        state.describe_pending.store(1, Ordering::SeqCst);

        RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds")
            .block_on(async {
                let cx = Cx::current().expect("block_on installs a current Cx");
                let mut apply = ToolDispatch::dispatch(
                    &dispatcher,
                    &cx,
                    DispatchContext::default(),
                    "oracle_set_session_level",
                    json!({
                        "level": "READ_WRITE",
                        "ttl_seconds": 60,
                        "execute": true,
                        "confirm": confirm,
                    }),
                );
                std::future::poll_fn(|task_cx| match apply.as_mut().poll(task_cx) {
                    Poll::Ready(outcome) => {
                        panic!("pending evidence dispatch unexpectedly completed: {outcome:?}")
                    }
                    Poll::Pending if state.describe_calls.load(Ordering::SeqCst) > 0 => {
                        Poll::Ready(())
                    }
                    Poll::Pending => {
                        task_cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                })
                .await;
                drop(apply);
            });

        state.describe_pending.store(0, Ordering::SeqCst);
        assert_eq!(level_and_generation(&dispatcher), before);
        assert!(
            sink.records().is_empty(),
            "no successful elevation audit exists, so live authority must stay unchanged"
        );
        let retry = dispatcher
            .dispatch(
                "oracle_set_session_level",
                json!({
                    "level": "READ_WRITE",
                    "ttl_seconds": 60,
                    "execute": true,
                    "confirm": confirm,
                }),
            )
            .expect_err("a staged transition still consumes its single-use confirmation");
        assert_eq!(retry.error_class, ErrorClass::ChallengeRequired);
    }

    #[test]
    fn uncertain_elevation_evidence_cannot_mutate_level_or_generation() {
        let state = Arc::new(ExecState::default());
        let (auditor, sink) = auditor_with_sink();
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            SessionLevelState::new(OperatingLevel::ReadWrite, false),
        )
        .with_auditor(auditor);
        let preview = dispatcher
            .dispatch(
                "oracle_set_session_level",
                json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
            )
            .expect("preview elevation");
        let confirm = preview["confirmation"]["confirm"]
            .as_str()
            .expect("elevation grant")
            .to_owned();
        let before = level_and_generation(&dispatcher);
        *state.describe_error.lock().expect("describe error mutex") = Some(DbError::Cancelled(
            "injected elevation evidence cancellation".to_owned(),
        ));

        let error = dispatcher
            .dispatch(
                "oracle_set_session_level",
                json!({
                    "level": "READ_WRITE",
                    "ttl_seconds": 60,
                    "execute": true,
                    "confirm": confirm,
                }),
            )
            .expect_err("uncertain evidence refuses elevation");
        assert_eq!(error.error_class, ErrorClass::ConnectionFailed);
        assert!(error.message.contains("unknown_discarded"), "{error:?}");
        assert_eq!(level_and_generation(&dispatcher), before);
        assert!(sink.records().is_empty());
        assert_eq!(
            dispatcher
                .connection_quarantine()
                .expect("quarantine lock")
                .expect("uncertain evidence quarantines")
                .outcome,
            AuditOutcome::UnknownDiscarded
        );
    }

    #[test]
    fn streaming_dispatch_preserves_durably_audited_elevation_after_late_cancellation() {
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds");
        runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            let sink = Arc::new(MemoryAuditSink::new());
            let auditor = Arc::new(Auditor::new(
                Box::new(CancelOnAppendSink {
                    inner: Arc::clone(&sink),
                    cx: cx.clone(),
                }),
                SigningKey::new(
                    "qa85-test-key",
                    b"qa85-cancel-after-elevation-audit".to_vec(),
                )
                .expect("valid test key"),
            ));
            let dispatcher = OracleDispatcher::new_with_profile_level(
                Box::new(ExecRecordingMock::new(Arc::new(ExecState::default()))),
                Some("dev".to_owned()),
                SessionLevelState::new(OperatingLevel::ReadWrite, false),
            )
            .with_auditor(auditor);
            let preview = match ToolDispatch::dispatch(
                &dispatcher,
                &cx,
                DispatchContext::default(),
                "oracle_set_session_level",
                json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
            )
            .await
            {
                Outcome::Ok(value) => value,
                other => panic!("elevation preview failed: {other:?}"),
            };
            let confirm = preview["confirmation"]["confirm"]
                .as_str()
                .expect("elevation grant")
                .to_owned();
            let before_generation = dispatcher
                .state
                .lock(&cx)
                .await
                .expect("dispatcher state lock")
                .grant_generation;
            let (frames_tx, _frames_rx) = mpsc::channel(1);
            let outcome = ToolDispatch::dispatch_stream(
                &dispatcher,
                &cx,
                DispatchContext::default(),
                "oracle_set_session_level",
                json!({
                    "level": "READ_WRITE",
                    "ttl_seconds": 60,
                    "execute": true,
                    "confirm": confirm,
                }),
                frames_tx,
            )
            .await;
            let value = match outcome {
                Outcome::Ok(value) => value,
                other => panic!("terminal elevation must win late cancellation: {other:?}"),
            };
            assert_eq!(value["changed"], json!(true));
            assert_eq!(value["session"]["current_level"], json!("READ_WRITE"));
            assert_eq!(value["deadline_observed_after_effect"], json!(true));
            let records = sink.records();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].outcome, AuditOutcome::Succeeded);

            cx.set_cancel_requested(false);
            let state = dispatcher
                .state
                .lock(&cx)
                .await
                .expect("dispatcher state lock after clearing test cancellation");
            assert_eq!(state.level.effective_level(), OperatingLevel::ReadWrite);
            assert!(state.grant_generation > before_generation);
        });
    }

    #[cfg(not(feature = "plsql-intelligence"))]
    #[test]
    fn ddl_mutators_resolve_uncertain_evidence_as_aborted_before_execute() {
        assert_engine_free_compile_counterpart(&[
            (
                "oracle_compile_object",
                json!({"owner":"APP","object_type":"PACKAGE","name":"EMP_API"}),
            ),
            (
                "oracle_create_or_replace",
                json!({"source_code":"CREATE OR REPLACE VIEW EMP_V AS SELECT 1 AS ID FROM dual"}),
            ),
            (
                "oracle_patch_source",
                json!({"owner":"APP","name":"EMP_API","object_type":"PACKAGE_BODY","old_text":"NULL","new_text":"NULL /* patched */"}),
            ),
        ]);
    }

    #[cfg(feature = "plsql-intelligence")]
    #[test]
    fn ddl_mutators_resolve_uncertain_evidence_as_aborted_before_execute() {
        assert_uncertain_ddl_preflight_aborts(
            "qa85-compile-evidence-cancel",
            "oracle_compile_object",
            json!({ "owner": "APP", "object_type": "PACKAGE", "name": "EMP_API" }),
        );
        assert_uncertain_ddl_preflight_aborts(
            "qa85-create-evidence-cancel",
            "oracle_create_or_replace",
            json!({
                "source_code": "CREATE OR REPLACE VIEW EMP_V AS SELECT 1 AS ID FROM dual"
            }),
        );
        assert_uncertain_ddl_preflight_aborts(
            "qa85-patch-evidence-cancel",
            "oracle_patch_source",
            json!({
                "owner": "APP",
                "name": "EMP_API",
                "object_type": "PACKAGE_BODY",
                "old_text": "NULL",
                "new_text": "NULL /* patched */"
            }),
        );
    }

    #[test]
    fn uncertain_dbms_output_setup_aborts_before_main_execute() {
        let state = Arc::new(ExecState::default());
        *state
            .dbms_output_enable_error
            .lock()
            .expect("DBMS_OUTPUT enable error mutex") = Some(DbError::Cancelled(
            "injected DBMS_OUTPUT setup cancellation".to_owned(),
        ));
        let intents = write_intent_log("qa85-dbms-output-enable-cancel");
        let (auditor, sink) = auditor_with_sink();
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
        )
        .with_auditor(auditor)
        .with_write_intent_log(Arc::clone(&intents));
        let sql = "BEGIN SYS.DBMS_OUTPUT.PUT_LINE('never-ran'); END;";
        let confirm = preview_confirm_with_args(
            &dispatcher,
            json!({ "sql": sql, "commit": true, "dbms_output": true }),
        );

        let error = dispatcher
            .dispatch(
                "oracle_execute",
                json!({
                    "sql": sql,
                    "commit": true,
                    "confirm": confirm,
                    "dbms_output": true,
                }),
            )
            .expect_err("uncertain DBMS_OUTPUT setup must fail closed");
        assert_eq!(error.error_class, ErrorClass::ConnectionFailed);
        assert!(error.message.contains("unknown_discarded"), "{error:?}");
        assert_eq!(state.dbms_output_enabled.load(Ordering::SeqCst), 1);
        assert!(
            state.executed.lock().expect("exec mutex").is_empty(),
            "the approved statement must not run after DBMS_OUTPUT setup uncertainty"
        );
        assert_eq!(state.commits.load(Ordering::SeqCst), 0);
        assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
        let records = sink.records();
        assert_eq!(records.len(), 2, "Pending plus terminal uncertainty");
        assert_eq!(records[0].outcome, AuditOutcome::Pending);
        assert_eq!(records[1].outcome, AuditOutcome::UnknownDiscarded);
        assert!(intents.unresolved().expect("intent snapshot").is_empty());
        let ledger = std::fs::read_to_string(intents.path().expect("intent path"))
            .expect("intent ledger is readable");
        assert!(ledger.contains("ABORTED_BEFORE_EXECUTE"), "{ledger}");
    }

    #[test]
    fn confirmed_commit_survives_late_cancellation_and_finalizes_durable_records() {
        let state = Arc::new(ExecState::default());
        state.cancel_on_commit.store(1, Ordering::SeqCst);
        let intents = write_intent_log("qa85-late-cancel-after-commit");
        let (auditor, sink) = auditor_with_sink();
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
        )
        .with_auditor(auditor)
        .with_write_intent_log(Arc::clone(&intents));
        let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
        let confirm = preview_confirm(&dispatcher, sql);

        run_with_current_cx(|cx| {
            let out = dispatcher
                .dispatch_with_cx(
                    cx,
                    "oracle_execute",
                    json!({ "sql": sql, "commit": true, "confirm": confirm }),
                )
                .expect("a confirmed commit remains successful after late cancellation");
            assert_eq!(out["executed"], json!(true));
            assert_eq!(out["committed"], json!(true));
            assert_eq!(out["deadline_observed_after_effect"], json!(true));
        });

        assert_eq!(state.commits.load(Ordering::SeqCst), 1);
        assert!(
            intents.unresolved().expect("intent snapshot").is_empty(),
            "known commit success resolves the durable write intent"
        );
        let all_records = sink.records();
        assert_eq!(
            all_records
                .iter()
                .filter(|record| record.tool == "impact_probe")
                .count(),
            4
        );
        let records = all_records
            .into_iter()
            .filter(|record| record.tool != "impact_probe")
            .collect::<Vec<_>>();
        assert_eq!(records.len(), 2, "pending plus terminal audit record");
        assert_eq!(records[0].outcome, AuditOutcome::Pending);
        assert_eq!(records[1].outcome, AuditOutcome::Succeeded);
    }

    #[test]
    fn rollback_preview_with_late_cancellation_is_not_reported_as_success() {
        let state = Arc::new(ExecState::default());
        state.cancel_on_rollback.store(1, Ordering::SeqCst);
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
        );
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds");
        let outcome = runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            ToolDispatch::dispatch(
                &dispatcher,
                &cx,
                DispatchContext::default(),
                "oracle_execute",
                json!({
                    "sql": "UPDATE employees SET name = name WHERE employee_id = 100",
                    "commit": false,
                }),
            )
            .await
        });

        assert!(
            matches!(outcome, Outcome::Cancelled(_)),
            "rollback-only execution is a cancellable preview, got {outcome:?}"
        );
        assert_eq!(state.commits.load(Ordering::SeqCst), 0);
        assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn issue49_cancel_successful_rollback_preserves_transaction_proof() {
        for failure in [
            DbError::Execute("ORA-01013: user requested cancel of current operation".to_owned()),
            DbError::Cancelled("driver break acknowledged".to_owned()),
        ] {
            let state = Arc::new(ExecState::default());
            *state.execute_error.lock().expect("execute error mutex") = Some(failure);
            let (auditor, sink) = auditor_with_sink();
            let dispatcher = OracleDispatcher::new_with_profile_level(
                Box::new(ExecRecordingMock::new(Arc::clone(&state))),
                Some("dev".to_owned()),
                read_write_level(),
            )
            .with_auditor(auditor);
            let args = json!({ "sql": "UPDATE employees SET name = name WHERE employee_id = 100", "commit": false });
            let error = dispatcher
                .dispatch("oracle_execute", args.clone())
                .expect_err("cancelled update does not return success");
            assert_eq!(error.statement_outcome, Some(StatementOutcome::RolledBack));
            assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
            assert_eq!(state.commits.load(Ordering::SeqCst), 0);
            assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
            let all_records = sink.records();
            assert_eq!(
                all_records
                    .iter()
                    .filter(|record| record.tool == "impact_probe")
                    .count(),
                2
            );
            let records = all_records
                .into_iter()
                .filter(|record| record.tool != "impact_probe")
                .collect::<Vec<_>>();
            assert_eq!(records.len(), 2);
            assert_eq!(records[0].outcome, AuditOutcome::Pending);
            assert_eq!(records[1].outcome, AuditOutcome::RolledBack);
            assert_eq!(
                dispatcher
                    .connection_quarantine()
                    .expect("quarantine lock")
                    .expect("uncertain wire stays quarantined")
                    .outcome,
                AuditOutcome::RolledBack
            );
            let retry = dispatcher
                .dispatch("oracle_execute", args)
                .expect_err("quarantine prevents replay despite known rollback");
            assert_eq!(retry.error_class, ErrorClass::RuntimeStateRequired);
            assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
        }
    }

    #[test]
    fn issue49_cancel_rollback_failure_quarantines_connection() {
        let state = Arc::new(ExecState::default());
        *state.execute_error.lock().expect("execute error mutex") = Some(DbError::Cancelled(
            "driver break acknowledged the blocked update".to_owned(),
        ));
        *state.rollback_error.lock().expect("rollback error mutex") = Some(DbError::Query(
            "rollback drain was not confirmed".to_owned(),
        ));
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
        );
        let sql = "UPDATE employees SET name = name WHERE employee_id = 100";

        let error = dispatcher
            .dispatch("oracle_execute", json!({ "sql": sql, "commit": false }))
            .expect_err("unconfirmed cancellation cleanup must refuse a result");
        assert_eq!(error.error_class, ErrorClass::ConnectionFailed);
        assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
        assert_eq!(
            error.statement_outcome,
            Some(StatementOutcome::ProtocolUnsynchronized)
        );
        assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
        let quarantine = dispatcher
            .connection_quarantine()
            .expect("quarantine lock")
            .expect("failed cancellation rollback quarantines the pinned connection");
        assert_eq!(quarantine.outcome, AuditOutcome::UnknownDiscarded);

        let retry = dispatcher
            .dispatch("oracle_execute", json!({ "sql": sql, "commit": false }))
            .expect_err("a quarantined cancelled mutation must never be replayed");
        assert_eq!(retry.error_class, ErrorClass::RuntimeStateRequired);
    }

    /// F-DI1: a held statement's effect already ran inside the open workspace
    /// transaction (Arc I) — pending, but real. Before the fix,
    /// `response_reports_terminal_effect` judged a `hold=true` result
    /// non-terminal (it only checked `committed`/`non_transactional_effect`),
    /// so a late client cancellation was reported as `Cancelled` even though
    /// the DML had already executed and was sitting in the workspace. An
    /// agent that reasonably retries after a `Cancelled` result would then
    /// call `oracle_execute(hold=true, ...)` again and apply the SAME
    /// statement a second time on top of the still-pending first one — a
    /// held-execute double-apply. The fix adds `held` to the terminal check;
    /// this test proves the late-cancelled held call now completes honestly.
    #[test]
    fn held_execute_survives_late_cancellation_and_is_not_reported_as_cancelled() {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
        );
        dispatcher
            .dispatch("oracle_checkpoint", json!({ "name": "before_change" }))
            .expect("checkpoint opens the workspace");

        let held_sql = "UPDATE employees SET salary = salary * 2 WHERE employee_id = :1";
        let held_confirm = preview_hold_confirm(&dispatcher, held_sql, json!([100]));

        // Only the held DML's execute (not the checkpoint's SAVEPOINT) should
        // observe a late cancellation.
        state.cancel_on_execute.store(1, Ordering::SeqCst);

        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds");
        let outcome = runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            ToolDispatch::dispatch(
                &dispatcher,
                &cx,
                DispatchContext::default(),
                "oracle_execute",
                json!({
                    "sql": "UPDATE employees SET salary = salary * 2 WHERE employee_id = :1",
                    "binds": [100],
                    "hold": true,
                    "confirm": held_confirm,
                }),
            )
            .await
        });

        let Outcome::Ok(value) = outcome else {
            panic!(
                "a held statement's effect already ran and must not be reported as cancelled, got {outcome:?}"
            );
        };
        assert_eq!(value["executed"], json!(true));
        assert_eq!(value["held"], json!(true));
        assert_eq!(value["committed"], json!(false));
        assert_eq!(
            state.executed.lock().expect("exec mutex").len(),
            2,
            "the checkpoint SAVEPOINT plus exactly one held DML execution"
        );
        assert_eq!(
            state.commits.load(Ordering::SeqCst),
            0,
            "holding never commits"
        );
        assert_eq!(
            state.rollbacks.load(Ordering::SeqCst),
            0,
            "holding must not end the transaction"
        );
    }

    /// Model a naive MCP client that retries a tool call whenever it observes a
    /// retryable `Cancelled`. The `attempts < 4` cap keeps a terminal-effect
    /// regression from hanging the suite: if a call whose database effect had
    /// already succeeded were (wrongly) reported `Cancelled`, this loop would
    /// re-dispatch it — re-applying the effect on each pass — until the cap, and
    /// the caller's execution-count assertion would then fail loudly. With the
    /// DI1/DI6 terminal-effect recognition the succeeded effect is reported `Ok`,
    /// so the loop stops after exactly one dispatch. Returns (attempts, final
    /// outcome). This drives the SAME async boundary the server uses
    /// (`ToolDispatch::dispatch`), where the `cx.is_cancel_requested() &&
    /// !terminal_result` decision lives — the sync `dispatch` helper bypasses it.
    async fn cancel_retry_loop(
        dispatcher: &OracleDispatcher,
        cx: &Cx,
        name: &str,
        args: Value,
    ) -> (u32, Outcome<Value, ErrorEnvelope>) {
        let mut attempts = 0u32;
        loop {
            attempts += 1;
            let outcome = ToolDispatch::dispatch(
                dispatcher,
                cx,
                DispatchContext::default(),
                name,
                args.clone(),
            )
            .await;
            if matches!(outcome, Outcome::Cancelled(_)) && attempts < 4 {
                // The client clears its cancellation and retries — precisely the
                // behavior the terminal-effect fix exists to make unnecessary.
                cx.set_cancel_requested(false);
                continue;
            }
            return (attempts, outcome);
        }
    }

    /// F-DI1 double-apply regression guard, driven through the naive retry loop
    /// the fix exists to stop. A held `oracle_execute` runs its DML on the wire,
    /// then the request deadline elapses during finalization (`cancel_on_execute`
    /// sets the cancel bit AFTER the wire effect returns, exactly as an outer
    /// deadline would). A client that retries on `Cancelled` would re-apply the
    /// held DML on top of the still-pending first one. Because the succeeded held
    /// effect is TERMINAL, the first dispatch returns `Ok`, the loop stops at
    /// attempt 1, and the DML is applied EXACTLY once. Were the terminal
    /// recognition to regress, attempt 1 would be `Cancelled`, the loop would
    /// retry, and `executed` would grow past the single held application.
    #[test]
    fn held_execute_deadline_boundary_retry_loop_applies_exactly_once() {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
        );
        dispatcher
            .dispatch("oracle_checkpoint", json!({ "name": "before_change" }))
            .expect("checkpoint opens the workspace");

        let held_sql = "UPDATE employees SET salary = salary * 2 WHERE employee_id = :1";
        let held_confirm = preview_hold_confirm(&dispatcher, held_sql, json!([100]));

        // From here every execute reports success on the wire and THEN trips the
        // request deadline — the finalization-window race the fix addresses.
        state.cancel_on_execute.store(1, Ordering::SeqCst);

        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds");
        let (attempts, outcome) = runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            cancel_retry_loop(
                &dispatcher,
                &cx,
                "oracle_execute",
                json!({
                    "sql": "UPDATE employees SET salary = salary * 2 WHERE employee_id = :1",
                    "binds": [100],
                    "hold": true,
                    "confirm": held_confirm,
                }),
            )
            .await
        });

        assert_eq!(
            attempts, 1,
            "a succeeded held effect is terminal; the retry loop must stop after the first dispatch"
        );
        let Outcome::Ok(value) = outcome else {
            panic!(
                "the terminal held effect must be reported Ok, not a retryable Cancelled: {outcome:?}"
            );
        };
        assert_eq!(value["executed"], json!(true));
        assert_eq!(value["held"], json!(true));
        assert_eq!(value["committed"], json!(false));
        assert_eq!(
            state.executed.lock().expect("exec mutex").len(),
            2,
            "the checkpoint SAVEPOINT plus EXACTLY ONE held DML execution — no double-apply"
        );
        assert_eq!(
            state.commits.load(Ordering::SeqCst),
            0,
            "holding never commits"
        );
        assert_eq!(
            state.rollbacks.load(Ordering::SeqCst),
            0,
            "holding must not end the transaction"
        );
    }

    /// F-DI6 double-apply regression guard for `oracle_undo_to`, the strongest of
    /// the three: `ROLLBACK TO SAVEPOINT` KEEPS its savepoint (Oracle semantics,
    /// mirrored by `commit_undo_to`), so a naive retry of the same undo genuinely
    /// re-runs the rollback — a real double-apply, not merely a redundant call.
    /// The rollback reaches Oracle and THEN the deadline trips. Because a taken
    /// undo is TERMINAL, the first dispatch returns `Ok`, the loop stops, and the
    /// `ROLLBACK TO SAVEPOINT` ran exactly once.
    #[test]
    fn undo_deadline_boundary_retry_loop_rolls_back_exactly_once() {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
        );
        dispatcher
            .dispatch("oracle_checkpoint", json!({ "name": "cp1" }))
            .expect("checkpoint opens the workspace");

        // The undo's ROLLBACK reaches Oracle, then the deadline trips.
        state.cancel_on_execute.store(1, Ordering::SeqCst);

        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds");
        let (attempts, outcome) = runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            cancel_retry_loop(&dispatcher, &cx, "oracle_undo_to", json!({ "name": "cp1" })).await
        });

        assert_eq!(
            attempts, 1,
            "a taken ROLLBACK TO SAVEPOINT is terminal; the retry loop must not re-run it"
        );
        let Outcome::Ok(value) = outcome else {
            panic!("a taken undo must be reported Ok, not a retryable Cancelled: {outcome:?}");
        };
        // Oracle identifiers are normalized to upper case by the checkpoint-name
        // validator, so the round-tripped name and statement come back upper-cased.
        assert_eq!(value["undone_to"], json!("CP1"));
        assert_eq!(value["statement"], json!("ROLLBACK TO SAVEPOINT CP1"));
        assert_eq!(
            state.executed.lock().expect("exec mutex").len(),
            2,
            "the SAVEPOINT plus EXACTLY ONE ROLLBACK TO SAVEPOINT — the undo ran once"
        );
        assert_eq!(
            state.commits.load(Ordering::SeqCst),
            0,
            "undo never commits"
        );
    }

    /// F-DI6 double-apply regression guard for `oracle_checkpoint`: the SAVEPOINT
    /// reaches Oracle and THEN the deadline trips. An established SAVEPOINT is
    /// TERMINAL, so the first dispatch returns `Ok` and the retry loop stops — the
    /// checkpoint is not re-established. (The duplicate-name guard is a second
    /// line of defense, but the point proven here is that no `Cancelled` is
    /// emitted for a savepoint Oracle already accepted.)
    #[test]
    fn checkpoint_deadline_boundary_retry_loop_establishes_savepoint_once() {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
        );

        // The SAVEPOINT reaches Oracle and THEN the deadline trips.
        state.cancel_on_execute.store(1, Ordering::SeqCst);

        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds");
        let (attempts, outcome) = runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            cancel_retry_loop(
                &dispatcher,
                &cx,
                "oracle_checkpoint",
                json!({ "name": "cp1" }),
            )
            .await
        });

        assert_eq!(
            attempts, 1,
            "an established SAVEPOINT is terminal; the retry loop must stop after the first dispatch"
        );
        let Outcome::Ok(value) = outcome else {
            panic!(
                "an established SAVEPOINT must be reported Ok, not a retryable Cancelled: {outcome:?}"
            );
        };
        // The checkpoint-name validator upper-cases the identifier, so the
        // response name and statement come back upper-cased.
        assert_eq!(value["checkpoint"], json!("CP1"));
        assert_eq!(value["statement"], json!("SAVEPOINT CP1"));
        assert_eq!(
            state.executed.lock().expect("exec mutex").len(),
            1,
            "exactly one SAVEPOINT reached Oracle — the checkpoint was not re-established"
        );
    }

    #[test]
    fn commit_in_doubt_remains_primary_when_terminal_audit_also_fails() {
        let state = Arc::new(ExecState::default());
        let intents = write_intent_log("qa85-commit-in-doubt-audit-failure");
        let memory_sink = Arc::new(MemoryAuditSink::new());
        let append_count = Arc::new(AtomicUsize::new(0));
        let auditor = Arc::new(Auditor::new(
            Box::new(FailAfterFirstAppendSink {
                inner: Arc::clone(&memory_sink),
                appends: Arc::clone(&append_count),
            }),
            SigningKey::new(
                "qa85-test-key",
                b"qa85-terminal-audit-failure-1234".to_vec(),
            )
            .expect("valid test key"),
        ));
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(CommitInDoubtMock {
                state: Arc::clone(&state),
            }),
            Some("dev".to_owned()),
            read_write_level(),
        )
        .with_auditor(auditor)
        .with_write_intent_log(Arc::clone(&intents));
        let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
        let confirm = preview_confirm(&dispatcher, sql);

        let err = dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": sql, "commit": true, "confirm": confirm }),
            )
            .expect_err("lost commit response remains commit-in-doubt");
        assert_eq!(err.error_class, ErrorClass::ConnectionFailed);
        assert!(err.message.contains("commit_in_doubt"), "{}", err.message);
        assert_eq!(append_count.load(Ordering::SeqCst), 2);
        let all_records = memory_sink.records();
        assert_eq!(
            all_records
                .iter()
                .filter(|record| record.tool == "impact_probe")
                .count(),
            4
        );
        assert_eq!(
            all_records
                .iter()
                .filter(|record| record.tool != "impact_probe")
                .count(),
            1,
            "only mutation Pending was durable"
        );
        assert_eq!(state.commits.load(Ordering::SeqCst), 1);
        assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
        assert_eq!(
            intents.unresolved().expect("intent snapshot").len(),
            1,
            "an in-doubt commit must leave its durable intent unresolved"
        );

        let later = dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect_err("commit-in-doubt quarantines the connection");
        assert_eq!(later.error_class, ErrorClass::RuntimeStateRequired);
    }

    #[test]
    fn cancelled_audit_evidence_preflight_quarantines_before_execute() {
        let state = Arc::new(ExecState::default());
        struct CancelMutationEvidence {
            state: Arc<ExecState>,
            inner: Arc<MemoryAuditSink>,
            completed_counts: AtomicUsize,
        }
        impl CancelMutationEvidence {
            fn after(&self, record: &AuditRecord) {
                if record.tool == "impact_probe"
                    && record.outcome == AuditOutcome::Succeeded
                    && self.completed_counts.fetch_add(1, Ordering::SeqCst) == 1
                {
                    *self.state.describe_error.lock().unwrap() = Some(DbError::Cancelled(
                        "injected audit-evidence cancellation".into(),
                    ));
                }
            }
        }
        impl AuditSink for CancelMutationEvidence {
            fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
                self.inner.append(record)?;
                self.after(record);
                Ok(())
            }
            fn append_with_verdict_certificate(
                &self,
                record: &AuditRecord,
                certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
            ) -> Result<(), AuditError> {
                self.inner
                    .append_with_verdict_certificate(record, certificate)?;
                self.after(record);
                Ok(())
            }
            fn flush(&self) -> Result<(), AuditError> {
                self.inner.flush()
            }
        }
        let sink = Arc::new(MemoryAuditSink::new());
        let auditor = Arc::new(Auditor::new(
            Box::new(CancelMutationEvidence {
                state: state.clone(),
                inner: sink.clone(),
                completed_counts: AtomicUsize::new(0),
            }),
            SigningKey::new("qa85-evidence", vec![9; 32]).unwrap(),
        ));
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
        )
        .with_auditor(auditor);
        let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
        let confirm = preview_confirm(&dispatcher, sql);

        let err = dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": sql, "commit": true, "confirm": confirm }),
            )
            .expect_err("uncertain audit evidence must stop before execute");
        assert_eq!(err.error_class, ErrorClass::ConnectionFailed);
        assert!(err.message.contains("unknown_discarded"), "{}", err.message);
        assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
        assert_eq!(state.commits.load(Ordering::SeqCst), 0);
        assert!(
            sink.records()
                .iter()
                .all(|record| record.tool == "impact_probe"),
            "mutation Pending is not written preflight"
        );

        let later = dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect_err("uncertain preflight quarantines the connection");
        assert_eq!(later.error_class, ErrorClass::RuntimeStateRequired);
    }

    #[test]
    fn uncertain_dbms_output_after_commit_is_in_band_and_quarantines_reuse() {
        let state = Arc::new(ExecState::default());
        *state.dbms_output_error.lock().expect("output error mutex") = Some(DbError::Cancelled(
            "injected DBMS_OUTPUT drain cancellation".to_owned(),
        ));
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
        );
        let sql = "BEGIN SYS.DBMS_OUTPUT.PUT_LINE('done'); END;";
        let confirm = preview_confirm_with_args(
            &dispatcher,
            json!({ "sql": sql, "commit": true, "dbms_output": true }),
        );

        let out = dispatcher
            .dispatch(
                "oracle_execute",
                json!({
                    "sql": sql,
                    "commit": true,
                    "confirm": confirm,
                    "dbms_output": true,
                }),
            )
            .expect("known commit survives optional diagnostic uncertainty");
        assert_eq!(out["executed"], json!(true));
        assert_eq!(out["committed"], json!(true));
        assert!(out.get("dbms_output").is_none());
        assert!(
            out["dbms_output_unavailable"]
                .as_str()
                .is_some_and(|reason| reason.contains("terminal database outcome")),
            "optional diagnostic loss is reported in-band: {out}"
        );
        assert_eq!(state.commits.load(Ordering::SeqCst), 1);

        let later = dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect_err("uncertain optional diagnostic quarantines later reuse");
        assert_eq!(later.error_class, ErrorClass::RuntimeStateRequired);
        assert!(later.message.contains("quarantined"), "{}", later.message);
    }
}

#[test]
fn revalidate_served_final_checkpoint_prevents_execution_after_consume() {
    use oraclemcp_audit::{AuditError, AuditRecord, AuditSink, SigningKey};
    struct DriftOnAttempt(Arc<ExecState>, oraclemcp_audit::MemoryAuditSink);
    impl AuditSink for DriftOnAttempt {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            if record.tool == "oracle_execute" && record.outcome == AuditOutcome::Pending {
                self.0.impact_schema_epoch.store(1, Ordering::SeqCst);
            }
            Ok(())
        }
        fn append_with_verdict_certificate(
            &self,
            record: &AuditRecord,
            certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
        ) -> Result<(), AuditError> {
            self.1.append_with_verdict_certificate(record, certificate)
        }
        fn flush(&self) -> Result<(), AuditError> {
            self.1.flush()
        }
    }
    let (dispatcher, state) = dispatcher();
    let token = confirm(
        &dispatcher,
        json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true}),
    );
    let auditor = Arc::new(Auditor::new(
        Box::new(DriftOnAttempt(
            state.clone(),
            oraclemcp_audit::MemoryAuditSink::new(),
        )),
        SigningKey::new("final-impact", vec![9; 32]).unwrap(),
    ));
    let dispatcher = dispatcher.with_auditor(auditor);
    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": UPDATE, "binds": ["Ada", 7], "commit": true, "confirm": token,
            }),
        )
        .expect_err("facts changed by the pre-execution audit callback must refuse");
    assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    assert!(state.executed.lock().unwrap().is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

#[test]
fn preview_signs_the_exact_displayed_decisive_binding() {
    let (dispatcher, _) = dispatcher();
    let preview = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true}),
        )
        .unwrap();
    let binding: oraclemcp_guard::ImpactBindingV1 =
        serde_json::from_value(preview["impact"]["binding"].clone()).unwrap();
    let token = preview["execute_confirmation"]["confirm"].as_str().unwrap();
    let signed_digest = token
        .rsplit_once('.')
        .unwrap()
        .0
        .rsplit_once('~')
        .unwrap()
        .1;
    let expected = binding
        .decisive_digest()
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(signed_digest, expected);
}

#[test]
fn unchanged_served_impact_round_trip_audits_both_digests() {
    let (dispatcher, state) = dispatcher();
    let (auditor, sink) = super::audit_wiring::auditor_with_sink();
    let dispatcher = dispatcher.with_auditor(auditor);
    let preview = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({"sql": UPDATE, "binds": ["Ada", 7], "commit": true}),
        )
        .unwrap();
    let impact: oraclemcp_guard::ImpactBindingV1 =
        serde_json::from_value(preview["impact"]["binding"].clone()).unwrap();
    let decisive = format!(
        "sha256:{}",
        impact
            .decisive_digest()
            .unwrap()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let result = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql": UPDATE, "binds": ["Ada", 7],
        "commit": true, "confirm": preview["execute_confirmation"]["confirm"]}),
        )
        .unwrap();
    assert_eq!(result["executed"], true);
    assert_eq!(state.executed.lock().unwrap().len(), 1);
    let records = sink
        .records()
        .into_iter()
        .filter(|record| record.tool == "oracle_execute")
        .collect::<Vec<_>>();
    assert_eq!(
        records.len(),
        2,
        "one durable attempt and one terminal record"
    );
    assert_eq!(records[0].outcome, AuditOutcome::Pending);
    assert_eq!(
        records[0].revalidated_at,
        Some(oraclemcp_audit::AuditRevalidationStage::BeforeConsume)
    );
    assert_eq!(records[1].outcome, AuditOutcome::Succeeded);
    assert_eq!(
        records[1].revalidated_at,
        Some(oraclemcp_audit::AuditRevalidationStage::BeforeExecute)
    );
    for record in records {
        assert_eq!(
            record.statement_digest.as_deref(),
            Some(oraclemcp_guard::sql_digest(UPDATE).as_str())
        );
        assert_eq!(record.decisive_digest.as_deref(), Some(decisive.as_str()));
        assert!(record.hash_is_valid());
    }
}

pub(super) fn mock_approval_count_rows(sql: &str) -> Option<Vec<OracleRow>> {
    if sql == CatalogQueryId::CurrentScn.spec().sql {
        return Some(vec![semantic_row(&[("OBSERVED_SCN", Some("424242"))])]);
    }
    if sql.to_ascii_uppercase().contains("SELECT COUNT(*)") && sql.contains("impact_probe") {
        return Some(vec![OracleRow {
            columns: vec![(
                "COUNT(*)".into(),
                OracleCell::new("NUMBER", Some("0".into())),
            )],
        }]);
    }
    None
}

pub(super) fn mock_complete_dependencies(
    sql: &str,
    binds: &[OracleBind],
) -> Option<Vec<OracleRow>> {
    if [
        CatalogQueryId::DependentsTransitive,
        CatalogQueryId::DependentsTransitiveVisible,
        CatalogQueryId::DependentsTransitiveAllSources,
        CatalogQueryId::DependentsTransitiveVisibleAllSources,
    ]
    .iter()
    .any(|id| sql == id.spec().sql)
    {
        let roots: Value = serde_json::from_str(string_bind(binds, 0)?).ok()?;
        let mut rows = Vec::new();
        for root in roots.as_array()? {
            let owner = root["owner"].as_str()?;
            let name = root["name"].as_str()?;
            let kind = root["type"].as_str()?;
            rows.push(semantic_row(&[
                ("ROW_KIND", Some("object")),
                ("OWNER", Some(owner)),
                ("NAME", Some(name)),
                ("TYPE", Some(kind)),
                ("OBJECT_ID", Some("42")),
                ("STATUS", Some("VALID")),
                ("LAST_DDL_TIME", Some("2026-10-31T00:00:00")),
            ]));
            let source_binds = [
                OracleBind::String(owner.into()),
                OracleBind::String(name.into()),
                OracleBind::String(kind.into()),
            ];
            let source = if kind == "VIEW" {
                Some("SELECT 1 N FROM SYS.DUAL".into())
            } else {
                mock_plain_table_dictionary(CatalogQueryId::ClosureSource.spec().sql, &source_binds)
                    .and_then(|source| {
                        source
                            .first()
                            .and_then(|row| row.text("TEXT"))
                            .map(str::to_owned)
                    })
            };
            if let Some(source) = source {
                rows.push(semantic_row(&[
                    ("ROW_KIND", Some("source")),
                    ("OWNER", Some(owner)),
                    ("NAME", Some(name)),
                    ("TYPE", Some(kind)),
                    ("OBJECT_ID", Some("42")),
                    ("LINE", Some("1")),
                    ("TEXT", Some(&source)),
                    ("SOURCE_LINES", Some("1")),
                    ("SOURCE_LENGTH", Some(&source.len().to_string())),
                ]));
            }
        }
        return Some(rows);
    }
    None
}

pub(super) fn execution_identity_row(
    dbid: &str,
    pdb: &str,
    instance: &str,
    number: &str,
) -> OracleRow {
    semantic_row(&[
        ("DBID", Some(dbid)),
        ("CON_UID", Some(pdb)),
        ("CON_DBID", Some(pdb)),
        ("CON_ID", Some("3")),
        ("CON_NAME", Some("FREEPDB1")),
        ("DB_UNIQUE_NAME", Some("FREE")),
        ("INSTANCE_NAME", Some(instance)),
        ("INSTANCE_NUMBER", Some(number)),
    ])
}

/// The synonyms of [`mock_plain_table_dictionary`]: owner and target table.
fn mock_synonym_target(name: &str) -> Option<(&'static str, &'static str)> {
    match name {
        "EMP_SYN" => Some(("APP", "EMPLOYEES")),
        "ORD_SYN" => Some(("APP", "ORDERS")),
        "EMP_PUB" => Some(("PUBLIC", "EMPLOYEES")),
        _ => None,
    }
}

pub(super) fn mock_plain_table_dictionary(
    sql: &str,
    binds: &[OracleBind],
) -> Option<Vec<OracleRow>> {
    if [
        CatalogQueryId::ExecutionIdentity,
        CatalogQueryId::PdbIdentity,
    ]
    .iter()
    .any(|id| id.spec().sql == sql)
    {
        return Some(vec![execution_identity_row("1", "2", "free", "1")]);
    }
    // Explicit complete metadata for synthetic ordinary-table and clean
    // compilation fixtures. Dedicated unit and native canaries test refusal.
    if sql == CatalogQueryId::ClosureIdentity.spec().sql {
        return Some(vec![semantic_row(&[
            ("DBID", Some("1")),
            ("CONTAINER_NAME", Some("FREEPDB1")),
            ("EDITION_NAME", Some("ORA$BASE")),
        ])]);
    }
    if sql == CatalogQueryId::DdlTriggers.spec().sql {
        return Some(Vec::new());
    }
    if sql == CatalogQueryId::DdlSessionContext.spec().sql {
        return Some(vec![semantic_row(&[
            ("SESSION_USER", Some("APP")),
            ("CURRENT_SCHEMA", Some("APP")),
        ])]);
    }
    if [
        CatalogQueryId::MutationTriggers,
        CatalogQueryId::MutationTriggerColumns,
        CatalogQueryId::MutationIndexes,
        CatalogQueryId::MutationIndexExpressions,
        CatalogQueryId::MutationVpdPolicies,
        CatalogQueryId::MutationFgaPolicies,
        CatalogQueryId::MutationForeignKeys,
        CatalogQueryId::MutationMvLogs,
        CatalogQueryId::HardParseAssociations,
        CatalogQueryId::HardParseIndexes,
    ]
    .iter()
    .any(|id| sql == id.spec().sql)
    {
        return Some(Vec::new());
    }
    if sql == CatalogQueryId::CreateTargetUserObject.spec().sql {
        return Some(vec![semantic_row(&[
            ("OBJECT_ID", Some("42")),
            ("STATUS", Some("VALID")),
            ("LAST_DDL_TIME", Some("2026-10-31T00:00:00")),
        ])]);
    }
    if sql == CatalogQueryId::MutationTarget.spec().sql
        || sql == CatalogQueryId::ClosureMemberObject.spec().sql
    {
        return Some(vec![semantic_row(&[
            ("OWNER", string_bind(binds, 0)),
            ("OBJECT_NAME", string_bind(binds, 1)),
            ("OBJECT_ID", Some("42")),
            ("STATUS", Some("VALID")),
            ("EDITION_NAME", None),
            ("LAST_DDL_TIME", Some("2026-10-31T00:00:00")),
        ])]);
    }
    if sql == CatalogQueryId::MutationColumns.spec().sql {
        return Some(
            [
                "ID",
                "K",
                "V",
                "NAME",
                "SCORE",
                "ACTIVE",
                "NOTE",
                "X",
                "STATE",
                "SALARY",
                "EMPLOYEE_ID",
                "C",
                "C1",
                "C2",
                "N",
                "STATUS",
                "TENANT_ID",
                "AMOUNT",
                "SECRET",
            ]
            .into_iter()
            .map(|name| {
                semantic_row(&[
                    ("OWNER", string_bind(binds, 0)),
                    ("TABLE_NAME", string_bind(binds, 1)),
                    ("COLUMN_NAME", Some(name)),
                    ("DATA_TYPE", Some("NUMBER")),
                    ("DATA_TYPE_OWNER", None),
                    ("DATA_DEFAULT", None),
                    ("DEFAULT_LENGTH", Some("0")),
                    ("VIRTUAL_COLUMN", Some("NO")),
                    ("HIDDEN_COLUMN", Some("NO")),
                    ("USER_GENERATED", Some("YES")),
                ])
            })
            .collect(),
        );
    }
    if sql == CatalogQueryId::ClosureCompilerSettings.spec().sql {
        return Some(vec![semantic_row(&[
            ("PLSQL_OPTIMIZE_LEVEL", Some("2")),
            ("PLSQL_CODE_TYPE", Some("INTERPRETED")),
            ("PLSQL_DEBUG", Some("FALSE")),
            ("PLSQL_WARNINGS", Some("DISABLE:ALL")),
            ("PLSQL_CCFLAGS", None),
            ("NLS_LENGTH_SEMANTICS", Some("BYTE")),
            ("PLSCOPE_SETTINGS", Some("IDENTIFIERS:NONE")),
        ])]);
    }
    if sql == CatalogQueryId::ClosureSource.spec().sql {
        let name = string_bind(binds, 1).unwrap_or("EMP_API");
        let source = match string_bind(binds, 2).unwrap_or("PACKAGE BODY") {
            "PACKAGE" => format!("PACKAGE {name} AS PROCEDURE p; END;\n"),
            "PACKAGE BODY" => {
                format!("PACKAGE BODY {name} AS PROCEDURE p IS BEGIN NULL; END; END;\n")
            }
            "PROCEDURE" => format!("PROCEDURE {name} AS BEGIN NULL; END;\n"),
            "FUNCTION" => format!("FUNCTION {name} RETURN NUMBER AS BEGIN RETURN 1; END;\n"),
            "TYPE" => format!("TYPE {name} AS OBJECT(id NUMBER);\n"),
            "TYPE BODY" => {
                format!("TYPE BODY {name} AS MEMBER PROCEDURE p IS BEGIN NULL; END; END;\n")
            }
            _ => return None,
        };
        return Some(vec![semantic_row(&[
            ("LINE", Some("1")),
            ("TEXT", Some(&source)),
        ])]);
    }
    if let Some(rows) = mock_relation_security_probe_rows(sql) {
        return Some(rows);
    }
    let normalized = sql.to_ascii_lowercase();
    if normalized.contains("sys_context('userenv', 'session_user')") {
        let mut context = semantic_row(&[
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
    if normalized.contains("data_type_owner is not null") {
        return Some(Vec::new());
    }
    if normalized.contains("from sys.all_synonyms where owner = 'public'")
        && normalized.contains("synonym_name = 'plan_table'")
    {
        return Some(vec![semantic_row(&[
            ("TABLE_OWNER", Some("SYS")),
            ("TABLE_NAME", Some("PLAN_TABLE$")),
            ("DB_LINK", None),
        ])]);
    }
    if normalized.contains("from sys.all_objects")
        && normalized.contains("object_name = 'plan_table'")
    {
        return Some(Vec::new());
    }
    if normalized.contains("from sys.all_tab_cols")
        && normalized.contains("where owner = :1 and table_name = :2")
        && normalized.contains("order by column_id")
    {
        return Some(vec![semantic_row(&[
            ("COLUMN_NAME", Some("ID")),
            ("DATA_TYPE", Some("NUMBER")),
            ("DATA_LENGTH", Some("22")),
            ("NULLABLE", Some("N")),
            ("DATA_DEFAULT", None),
            ("VIRTUAL_COLUMN", Some("NO")),
            ("HIDDEN_COLUMN", Some("NO")),
            ("USER_GENERATED", Some("YES")),
        ])]);
    }
    if normalized.contains("from sys.all_indexes") && normalized.contains("ityp_owner") {
        return Some(Vec::new());
    }
    if normalized.contains("t.owner = 'sys'") && normalized.contains("t.table_name = 'plan_table$'")
    {
        return Some(vec![semantic_row(&[
            ("TEMPORARY", Some("Y")),
            ("DURATION", Some("SYS$SESSION")),
            ("OBJECT_ID", Some("901")),
        ])]);
    }
    if normalized.contains("from sys.all_objects")
        && normalized.contains("object_id, status, edition_name")
    {
        let owner = string_bind(binds, 0).unwrap_or("APP");
        let name = string_bind(binds, 1).unwrap_or("DUAL");
        if mock_synonym_target(name).is_some() {
            return Some(Vec::new());
        }
        let kind = if name == "EMP_VIEW" || owner == "RPT" {
            "VIEW"
        } else {
            "TABLE"
        };
        return Some(vec![semantic_row(&[
            ("OWNER", Some(owner)),
            ("OBJECT_NAME", Some(name)),
            ("OBJECT_TYPE", Some(kind)),
            ("OBJECT_ID", Some("42")),
            ("STATUS", Some("VALID")),
            ("EDITION_NAME", None),
        ])]);
    }
    if normalized.contains("from sys.all_tab_columns") && normalized.contains("column_name = :1") {
        let column = string_bind(binds, 0).unwrap_or("ID").to_ascii_uppercase();
        return match column.as_str() {
            "ID" | "EMBEDDING" | "LABEL" | "ORDER_NOTE" => Some(vec![semantic_row(&[
                ("OWNER", Some("APP")),
                ("TABLE_NAME", Some("ORDERS")),
                ("COLUMN_NAME", Some(column.as_str())),
                ("COLUMN_ID", Some("1")),
            ])]),
            _ => Some(Vec::new()),
        };
    }
    if normalized.contains("from sys.all_synonyms")
        && let Some((name, (owner, table))) =
            string_bind(binds, 1).and_then(|name| Some((name, mock_synonym_target(name)?)))
    {
        if string_bind(binds, 0) != Some(owner) {
            return Some(Vec::new());
        }
        return Some(vec![semantic_row(&[
            ("OWNER", Some(owner)),
            ("SYNONYM_NAME", Some(name)),
            ("TABLE_OWNER", Some("APP")),
            ("TABLE_NAME", Some(table)),
            ("DB_LINK", None),
            ("OBJECT_ID", Some("43")),
            ("STATUS", Some("VALID")),
            ("EDITION_NAME", None),
        ])]);
    }
    if normalized.contains("from sys.all_synonyms")
        || normalized.contains("from sys.all_arguments")
        || (normalized.contains("from sys.all_tab_columns")
            && !normalized.contains("table_name = :2"))
    {
        return Some(Vec::new());
    }
    if normalized.contains("from sys.all_tab_columns") && normalized.contains("table_name = :2") {
        let column = string_bind(binds, 2).unwrap_or("VALUE");
        // The one column that only a single table has.
        if column == "ORDER_NOTE" && string_bind(binds, 1) != Some("ORDERS") {
            return Some(Vec::new());
        }
        return Some(vec![semantic_row(&[
            ("COLUMN_NAME", Some(column)),
            ("COLUMN_ID", Some("1")),
        ])]);
    }
    // Only the bounded live-read-proof probes (`... AND ROWNUM <= 1`) are answered
    // here; the bulk catalog-extraction queries (`... WHERE owner IN (...)`, no
    // ROWNUM) must fall through to `catalog_extract_empty_rowset` so they yield an
    // empty rowset with the extraction's own column shape, not this probe shape.
    if normalized.contains("from sys.all_policies") && normalized.contains("rownum") {
        if normalized.contains("object_owner = :1")
            || normalized.contains("(object_owner, object_name) in")
        {
            return Some(Vec::new());
        }
        return Some(vec![semantic_row(&[(
            "POLICY_NAME",
            Some("VISIBLE_POLICY"),
        )])]);
    }
    if normalized.contains("from sys.all_audit_policies") {
        return Some(Vec::new());
    }
    if normalized.contains("from sys.all_tab_cols") && normalized.contains("rownum") {
        if normalized.contains("virtual_column = 'yes'") {
            return Some(Vec::new());
        }
        return Some(vec![semantic_row(&[("COLUMN_NAME", Some("ID"))])]);
    }
    None
}
