//! oraclemcp-nqauq: a source patch is bound to the previewed owner and name.
//!
//! ALL_SOURCE blanks the schema on line 1, so re-issuing its text as
//! `CREATE OR REPLACE` landed the unit in the session's current schema while the
//! response named the previewed owner. These pin the owner-qualified statement,
//! the refusals for a header that names another target, and that a confirmation
//! minted for one owner cannot apply to another.

use super::*;

#[cfg(feature = "plsql-intelligence")]
#[test]
fn package_body_source_impact_compares_both_bodies_with_the_stored_specification() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::Ddl, false),
    );
    let body = "CREATE OR REPLACE PACKAGE BODY APP.EMP_API AS PROCEDURE P IS n NUMBER; BEGIN SELECT 1 INTO n FROM SYS.DUAL; END; END;";
    let preview = dispatcher
        .dispatch("oracle_create_or_replace", json!({"source_code":body}))
        .unwrap();
    let effects = &preview["impact"]["effects"];
    assert_eq!(effects["status"], "computed", "{effects}");
    let value = &effects["value"];
    assert_eq!(value["before_status"], "computed", "{value}");
    assert_eq!(
        value["unknown_reasons"],
        json!({"before":[], "after":[]}),
        "{value}"
    );
    assert_eq!(value["before"], json!([]));
    assert_eq!(value["after"], json!(["ReadDb"]));
    assert_eq!(value["added"], json!(["ReadDb"]));
    assert_eq!(preview["source_preview"]["text"], body);
    assert_eq!(preview["confirmation"], Value::Null);
    assert!(state.executed.lock().unwrap().is_empty());
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn package_specification_drift_rejects_an_unchanged_body_confirmation() {
    struct PackageCatalog {
        inner: ExecRecordingMock,
        spec: Arc<Mutex<String>>,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for PackageCatalog {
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
            if sql == CatalogQueryId::GetSource.spec().sql
                && string_bind(binds, 2) == Some("PACKAGE")
            {
                assert_eq!(string_bind(binds, 0), Some("APP"));
                assert_eq!(string_bind(binds, 1), Some("EMP_API"));
                return Ok(vec![semantic_row(&[(
                    "TEXT",
                    Some(&self.spec.lock().unwrap()),
                )])]);
            }
            self.inner.query_rows(cx, sql, binds).await
        }
        async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
            panic!("specification drift reached execution")
        }
        async fn commit(&self, _: &Cx) -> Result<(), DbError> {
            panic!("specification drift reached commit")
        }
        async fn rollback(&self, cx: &Cx) -> Result<(), DbError> {
            self.inner.rollback(cx).await
        }
    }

    let spec = Arc::new(Mutex::new(
        "PACKAGE EMP_API AS PROCEDURE P; END;".to_owned(),
    ));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(PackageCatalog {
            inner: ExecRecordingMock::new(Arc::new(ExecState::default())),
            spec: spec.clone(),
        }),
        Some("dev".to_owned()),
        ddl_level(),
    );
    let args = json!({"owner":"APP", "name":"EMP_API", "object_type":"PACKAGE BODY"});
    let preview = || {
        dispatcher
            .dispatch("oracle_compile_object", args.clone())
            .unwrap()
    };
    let before = preview();
    spec.lock().unwrap().push_str(" /* changed */");
    let after = preview();
    assert_eq!(before["impact"]["effects"], after["impact"]["effects"]);
    let commitment = "/impact/binding/decisive/action_fields/source_effects/value";
    assert_ne!(
        before.pointer(commitment).unwrap(),
        after.pointer(commitment).unwrap()
    );
    let mut apply = args;
    apply["execute"] = json!(true);
    apply["confirm"] = before["confirmation"]["confirm"].clone();
    let err = dispatcher
        .dispatch("oracle_compile_object", apply)
        .unwrap_err();
    assert_eq!(err.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(err.statement_outcome, Some(StatementOutcome::NotStarted));
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn quoted_qualified_create_preview_has_source_impact() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::Ddl, false),
    );
    let preview = |target| {
        let source = format!(
            "CREATE OR REPLACE PACKAGE BODY {target} AS PROCEDURE P IS BEGIN NULL; END; END;"
        );
        let result = dispatcher
            .dispatch("oracle_create_or_replace", json!({"source_code": source}))
            .expect("inspectable CREATE preview");
        assert_eq!(result["source_preview"]["text"], source);
        assert_eq!(result["preview"], true);
        assert_eq!(result["applied"], false);
        assert_eq!(result["confirmation"], Value::Null);
        result
    };

    let plain = preview("app.emp_api");
    assert_eq!(plain["impact"]["effects"]["status"], "computed");
    assert_eq!(
        plain["impact"]["effects"]["value"]["before_status"],
        "computed"
    );
    assert_eq!(
        plain["impact"]["effects"]["value"]["unknown_reasons"],
        json!({"before": [], "after": []}),
    );
    // A package body alone leaves some SAST rules without a package spec.
    assert_eq!(plain["impact"]["sast"]["status"], "estimated");
    assert_eq!(plain["impact"]["sast"]["value"]["complete"], false);
    let identity = json!({"owner":"APP", "name":"EMP_API", "object_type":"PACKAGE BODY"});
    assert_eq!(plain["detected_object"], identity);
    assert_eq!(plain["required_level"], "DDL");
    assert_eq!(plain["gate_decision"], "require_step_up");
    for target in [
        r#""APP"."EMP_API""#,
        r#""APP" . emp_api"#,
        r#"app."EMP_API""#,
    ] {
        let result = preview(target);
        assert_eq!(result["detected_object"], identity, "{target}");
        assert_eq!(
            result["required_level"], plain["required_level"],
            "{target}"
        );
        assert_eq!(result["gate_decision"], plain["gate_decision"], "{target}");
        assert_eq!(
            result["impact"]["effects"], plain["impact"]["effects"],
            "{target}"
        );
        assert_eq!(
            result["impact"]["sast"], plain["impact"]["sast"],
            "{target}"
        );
    }

    let source_reads = || {
        state
            .queried
            .lock()
            .expect("query mutex")
            .iter()
            .filter(|sql| *sql == CatalogQueryId::GetSource.spec().sql)
            .count()
    };
    let reads = source_reads();
    assert_eq!(reads, 8);
    for target in [
        r#""App"."EMP_API""#,
        r#""APP"."Emp_Api""#,
        r#""APP"."EMP""API""#,
    ] {
        let result = preview(target);
        assert_eq!(result["detected_object"], Value::Null, "{target}");
        assert_eq!(
            result["impact"]["effects"]["status"], "unavailable",
            "{target}"
        );
        assert_eq!(
            result["impact"]["effects"]["reason"], "not_collected",
            "{target}"
        );
    }
    assert_eq!(source_reads(), reads);
    assert!(state.executed.lock().expect("executed SQL").is_empty());
}

fn qualify(
    source: &str,
    owner: &str,
    name: &str,
    object_type: &str,
) -> Result<String, ErrorEnvelope> {
    owner_qualified_patch_ddl(source, owner, name, object_type, "oracle_patch_source")
}

#[test]
fn owner_less_stored_header_is_bound_to_the_previewed_owner() {
    // Oracle's ALL_SOURCE text for `CREATE PROCEDURE W4O_X.P_SRC AS ...`: the
    // qualifier is blanked, not kept.
    let stored = "PROCEDURE                  P_SRC AS\n  v NUMBER := 7;\nBEGIN\n  NULL;\nEND;";
    assert_eq!(
        qualify(stored, "W4O_X", "P_SRC", "PROCEDURE").expect("owner-less header binds"),
        "CREATE OR REPLACE PROCEDURE W4O_X.P_SRC AS\n  v NUMBER := 7;\nBEGIN\n  NULL;\nEND;"
    );
}

#[test]
fn every_stored_unit_header_shape_is_qualified_in_place() {
    let cases = [
        (
            "package body emp_api as\nEND;",
            "APP",
            "EMP_API",
            "PACKAGE BODY",
            "CREATE OR REPLACE package body APP.EMP_API as\nEND;",
        ),
        (
            "TYPE BODY EMPLOYEE_T AS\nEND;",
            "APP",
            "EMPLOYEE_T",
            "TYPE BODY",
            "CREATE OR REPLACE TYPE BODY APP.EMPLOYEE_T AS\nEND;",
        ),
        (
            "TRIGGER TRG_A\nBEFORE INSERT ON APP.T FOR EACH ROW\nBEGIN NULL; END;",
            "APP",
            "TRG_A",
            "TRIGGER",
            "CREATE OR REPLACE TRIGGER APP.TRG_A\nBEFORE INSERT ON APP.T FOR EACH ROW\nBEGIN NULL; END;",
        ),
        (
            "EDITIONABLE FUNCTION \"MixedCase\" RETURN NUMBER AS BEGIN RETURN 1; END;",
            "APP",
            "MixedCase",
            "FUNCTION",
            "CREATE OR REPLACE EDITIONABLE FUNCTION APP.\"MixedCase\" RETURN NUMBER AS BEGIN RETURN 1; END;",
        ),
        (
            "PACKAGE APP.EMP_API AS\nEND;",
            "APP",
            "EMP_API",
            "PACKAGE",
            "CREATE OR REPLACE PACKAGE APP.EMP_API AS\nEND;",
        ),
        (
            "\n  CREATE OR REPLACE FORCE EDITIONABLE VIEW APP.V_EMP (\"ID\") AS SELECT 1 FROM DUAL",
            "APP",
            "V_EMP",
            "VIEW",
            "CREATE OR REPLACE FORCE EDITIONABLE VIEW APP.V_EMP (\"ID\") AS SELECT 1 FROM DUAL",
        ),
    ];
    for (stored, owner, name, object_type, expected) in cases {
        assert_eq!(
            qualify(stored, owner, name, object_type).expect("stored header binds"),
            expected,
            "{object_type} {owner}.{name}"
        );
    }
}

#[test]
fn a_header_naming_another_target_is_refused() {
    let refusals = [
        // A patch that renames the unit re-targets the statement.
        ("PROCEDURE P_OTHER AS BEGIN NULL; END;", "PROCEDURE"),
        // An explicit qualifier for a different owner.
        ("PROCEDURE SYS.P_SRC AS BEGIN NULL; END;", "PROCEDURE"),
        // The stored text does not start with the object type.
        (
            "FUNCTION P_SRC RETURN NUMBER AS BEGIN RETURN 1; END;",
            "PROCEDURE",
        ),
        // A name that merely starts like the object's name.
        ("PROCEDURE P_SRC_2 AS BEGIN NULL; END;", "PROCEDURE"),
        // A keyword glued to the name is not the keyword.
        ("PROCEDUREP_SRC AS BEGIN NULL; END;", "PROCEDURE"),
    ];
    for (stored, object_type) in refusals {
        let err = qualify(stored, "W4O_X", "P_SRC", object_type).expect_err(stored);
        assert_eq!(err.error_class, ErrorClass::InvalidArguments, "{stored}");
        assert!(
            err.message.contains("must keep the header of"),
            "{stored}: {}",
            err.message
        );
    }
}

#[cfg(feature = "plsql-intelligence")]
fn exec_dispatcher() -> (OracleDispatcher, Arc<ExecState>) {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
    );
    (dispatcher, state)
}

fn patch_args(owner: &str) -> Value {
    json!({
        "owner": owner,
        "name": "EMP_API",
        "object_type": "PACKAGE_BODY",
        "old_text": "NULL",
        "new_text": "NULL /* patched */",
    })
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn applied_patch_executes_the_owner_qualified_statement_and_reports_it() {
    assert_engine_free_compile_counterpart(&[("oracle_patch_source", patch_args("APP"))]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn applied_patch_executes_the_owner_qualified_statement_and_reports_it() {
    let (dispatcher, state) = exec_dispatcher();
    let preview = dispatcher
        .dispatch("oracle_patch_source", patch_args("APP"))
        .expect("patch preview succeeds");
    let mut execute = patch_args("APP");
    execute["execute"] = json!(true);
    execute["confirm"] = preview["confirmation"]["confirm"].clone();
    let out = dispatcher
        .dispatch("oracle_patch_source", execute)
        .expect("patch execute succeeds");

    let executed = state.executed.lock().expect("executed SQL");
    assert_eq!(executed.len(), 1);
    // The mock's stored text has no owner on line 1, exactly like ALL_SOURCE.
    assert!(
        executed[0]
            .0
            .starts_with("CREATE OR REPLACE PACKAGE BODY APP.EMP_API AS"),
        "{}",
        executed[0].0
    );
    assert_eq!(
        out["executed_target"],
        json!({
            "owner": "APP",
            "name": "EMP_API",
            "object_type": "PACKAGE BODY",
            "statement_head": "CREATE OR REPLACE PACKAGE BODY APP.EMP_API AS",
        })
    );
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn a_confirmation_minted_for_one_owner_cannot_apply_to_another() {
    assert_engine_free_compile_counterpart(&[
        ("oracle_patch_source", patch_args("APP")),
        ("oracle_patch_source", patch_args("OTHER")),
    ]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn a_confirmation_minted_for_one_owner_cannot_apply_to_another() {
    let (dispatcher, state) = exec_dispatcher();
    let preview = dispatcher
        .dispatch("oracle_patch_source", patch_args("APP"))
        .expect("patch preview succeeds");
    let mut execute = patch_args("OTHER");
    execute["execute"] = json!(true);
    execute["confirm"] = preview["confirmation"]["confirm"].clone();
    let err = dispatcher
        .dispatch("oracle_patch_source", execute)
        .expect_err("a grant for APP.EMP_API must not apply to OTHER.EMP_API");
    assert!(
        matches!(
            err.error_class,
            ErrorClass::ChallengeRequired | ErrorClass::RepreviewRequired
        ),
        "{:?}: {}",
        err.error_class,
        err.message
    );
    assert!(
        state.executed.lock().expect("executed SQL").is_empty(),
        "nothing may execute on a mismatched confirmation"
    );
}
