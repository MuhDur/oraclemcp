//! Stored PL/SQL that calls a function whose name the engine takes for syntax.
//! Every route that proves stored code refuses it, and still admits the same
//! code when it calls a harmless function by an ordinary name.

use super::*;
use oraclemcp_db::mutation_closure::{MutationRoutineUse, read_pinned_mutation_routine_source};

struct Unit {
    kind: &'static str,
    name: &'static str,
    source: String,
    uses: Vec<(&'static str, &'static str, &'static str)>,
}

/// The names of the functions that the stored code calls.
#[derive(Clone, Copy)]
struct Callee {
    name: &'static str,
    body: &'static str,
}

const PURE: Callee = Callee {
    name: "PUREFN",
    body: "BEGIN RETURN 1; END",
};
const UNSEEN: [&str; 4] = ["NEW", "SOME", "USING", "UNIQUE"];

fn unseen(name: &'static str) -> Callee {
    Callee {
        name,
        body: "PRAGMA AUTONOMOUS_TRANSACTION; BEGIN DELETE FROM APP.LOG; COMMIT; RETURN 1; END",
    }
}

impl Callee {
    fn unit(self) -> Unit {
        Unit {
            kind: "FUNCTION",
            name: self.name,
            source: format!(
                "FUNCTION {}(a VARCHAR2) RETURN NUMBER IS {};\n",
                self.name, self.body
            ),
            uses: Vec::new(),
        }
    }

    fn select(self) -> String {
        format!("SELECT {}('1') INTO n FROM SYS.DUAL;", self.name)
    }
}

const DUAL: (&str, &str, &str) = ("SYS", "DUAL", "TABLE");

/// A dictionary with these units over the ordinary recording connection.
struct StoredCode {
    inner: ExecRecordingMock,
    units: Vec<Unit>,
}

impl StoredCode {
    fn new(state: &Arc<ExecState>, units: Vec<Unit>) -> Self {
        Self {
            inner: ExecRecordingMock::new(Arc::clone(state)),
            units,
        }
    }

    fn answer(&self, sql: &str, binds: &[OracleBind]) -> Option<Vec<OracleRow>> {
        const DDL_TIME: &str = "2026-10-31T00:00:00";
        let is = |id: CatalogQueryId| sql == id.spec().sql;
        if is(CatalogQueryId::MutationTriggers) || is(CatalogQueryId::DdlTriggers) {
            let ddl = is(CatalogQueryId::DdlTriggers);
            return Some(
                self.units
                    .iter()
                    .filter(|unit| {
                        unit.kind == "TRIGGER" && unit.source.contains("ON SCHEMA") == ddl
                    })
                    .map(|unit| {
                        semantic_row(&[
                            ("OWNER", Some("APP")),
                            ("TRIGGER_NAME", Some(unit.name)),
                            ("TABLE_OWNER", Some("APP")),
                            ("TABLE_NAME", (!ddl).then_some("T")),
                            (
                                "BASE_OBJECT_TYPE",
                                Some(if ddl { "SCHEMA" } else { "TABLE" }),
                            ),
                            ("COLUMN_NAME", None),
                            (
                                "TRIGGER_TYPE",
                                Some(if ddl {
                                    "AFTER EVENT"
                                } else {
                                    "BEFORE EACH ROW"
                                }),
                            ),
                            (
                                "TRIGGERING_EVENT",
                                Some(if ddl { "CREATE" } else { "UPDATE" }),
                            ),
                            ("STATUS", Some("ENABLED")),
                            ("WHEN_CLAUSE", None),
                            ("ACTION_TYPE", Some("PL/SQL")),
                            ("CROSSEDITION", Some("NO")),
                        ])
                    })
                    .collect(),
            );
        }
        let bind = |at| string_bind(binds, at).unwrap_or_default();
        let named = |unit: &&Unit| bind(0) == "APP" && bind(1) == unit.name;
        if is(CatalogQueryId::ClosureRoutineAuthid) {
            let unit = self.units.iter().find(named)?;
            let whole_package = unit.kind.starts_with("PACKAGE") && bind(2).is_empty();
            return Some(vec![semantic_row(&[
                ("AUTHID", Some("DEFINER")),
                ("SUBPROGRAM_ID", Some(if whole_package { "0" } else { "1" })),
                ("OVERLOAD", None),
            ])]);
        }
        let at = self
            .units
            .iter()
            .position(|unit| named(&unit) && bind(2) == unit.kind)?;
        let unit = &self.units[at];
        let id = |at: usize| (at + 100).to_string();
        if is(CatalogQueryId::ClosureMemberObject) {
            return Some(vec![semantic_row(&[
                ("OBJECT_ID", Some(&id(at))),
                ("STATUS", Some("VALID")),
                ("LAST_DDL_TIME", Some(DDL_TIME)),
            ])]);
        }
        if is(CatalogQueryId::ClosureSource) {
            return Some(vec![semantic_row(&[
                ("LINE", Some("1")),
                ("TEXT", Some(&unit.source)),
            ])]);
        }
        if is(CatalogQueryId::ClosureDependencies) {
            let target = |name: &str, kind: &str| {
                self.units
                    .iter()
                    .position(|unit| unit.name == name && unit.kind == kind)
                    .map_or_else(|| "42".to_owned(), id)
            };
            return Some(
                unit.uses
                    .iter()
                    .map(|(owner, name, kind)| {
                        semantic_row(&[
                            ("REFERENCED_OWNER", Some(owner)),
                            ("REFERENCED_NAME", Some(name)),
                            ("REFERENCED_TYPE", Some(kind)),
                            ("REFERENCED_LINK_NAME", None),
                            ("DEPENDENCY_TYPE", Some("HARD")),
                            ("TARGET_OBJECT_ID", Some(&target(name, kind))),
                            ("TARGET_LAST_DDL_TIME", Some(DDL_TIME)),
                            ("TARGET_STATUS", Some("VALID")),
                        ])
                    })
                    .collect(),
            );
        }
        None
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for StoredCode {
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
        match self.answer(sql, binds) {
            Some(rows) => Ok(rows),
            None => self.inner.query_rows(cx, sql, binds).await,
        }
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
}

fn trigger(event: &str, callee: Callee) -> Vec<Unit> {
    let source = format!(
        "TRIGGER T_CALLS {event} DECLARE n NUMBER; BEGIN {} END;\n",
        callee.select()
    );
    vec![
        Unit {
            kind: "TRIGGER",
            name: "T_CALLS",
            source,
            uses: vec![DUAL, ("APP", callee.name, "FUNCTION")],
        },
        callee.unit(),
    ]
}

fn block_on<T>(work: impl AsyncFnOnce(&Cx) -> T) -> T {
    RuntimeBuilder::current_thread()
        .build()
        .expect("test runtime")
        .block_on(async { work(&Cx::current().expect("current context")).await })
}

/// Whether a DML tool admits an update whose row trigger calls `callee`.
fn update_runs(tool: &str, callee: Callee) -> bool {
    let sql = "UPDATE APP.T SET STATUS = 1 WHERE ID = 1";
    let state = Arc::new(ExecState::default());
    let units = trigger("BEFORE UPDATE ON APP.T FOR EACH ROW", callee);
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(StoredCode::new(&state, units)),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let result = dispatcher.dispatch(tool, json!({ "sql": sql }));
    let executed = executed_statements(&state)
        .iter()
        .any(|sql| sql.contains("UPDATE APP.T"));
    match (tool, result) {
        ("oracle_preview_dml", Ok(preview)) => {
            assert_eq!(preview["previewed"], json!(executed), "{preview}");
        }
        (_, Ok(_)) => assert!(executed),
        (_, Err(error)) => {
            assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
            assert_eq!(
                error.impact_decisive.unwrap().field,
                "mutation_effect_closure"
            );
            assert!(!executed);
        }
    }
    executed
}

#[test]
fn preview_dml_refuses_a_trigger_with_an_unseen_call() {
    assert!(update_runs("oracle_preview_dml", PURE));
    for name in UNSEEN {
        assert!(!update_runs("oracle_preview_dml", unseen(name)), "{name}");
    }
}

#[test]
fn execute_refuses_a_trigger_with_an_unseen_call() {
    assert!(update_runs("oracle_execute", PURE));
    for name in UNSEEN {
        assert!(!update_runs("oracle_execute", unseen(name)), "{name}");
    }
}

#[test]
fn package_tools_refuse_a_member_with_an_unseen_call() {
    // The callee is a function of the schema, or another member of the package.
    let proven = |select: &str, callee: Callee, own: bool| {
        let member = callee.unit().source;
        let declaration = "FUNCTION F RETURN NUMBER;";
        let (spec, body) = if own {
            let own = format!("FUNCTION {}(a VARCHAR2) RETURN NUMBER;", callee.name);
            (own, member)
        } else {
            Default::default()
        };
        let mut uses = vec![DUAL, ("APP", "PKG", "PACKAGE")];
        if !own {
            uses.push(("APP", callee.name, "FUNCTION"));
        }
        let units = vec![
            Unit {
                kind: "PACKAGE",
                name: "PKG",
                source: format!("PACKAGE PKG AUTHID DEFINER AS {declaration} {spec} END;\n"),
                uses: Vec::new(),
            },
            Unit {
                kind: "PACKAGE BODY",
                name: "PKG",
                source: format!(
                    "PACKAGE BODY PKG AS {body} FUNCTION F RETURN NUMBER IS n NUMBER; BEGIN {select} RETURN n; END; END;\n"
                ),
                uses,
            },
            callee.unit(),
        ];
        let result: oraclemcp_core::PackageArgDef = serde_json::from_value(json!({
            "oracle_type": "NUMBER", "direction": "RETURN", "bind_name": "result"
        }))
        .unwrap();
        block_on(async |cx| {
            let conn = StoredCode::new(&Arc::default(), units);
            let mut source = read_pinned_mutation_routine_source(
                cx,
                &conn,
                "APP",
                "PKG",
                "PACKAGE BODY",
                Some("F"),
                Some(1),
            )
            .await
            .unwrap();
            source.use_context = MutationRoutineUse::CustomToolCall;
            crate::mutation_closure::EngineMutationEffects
                .prove_package_call(cx, &conn, &source, &[result])
                .await
                .is_ok()
        })
    };
    // The engine proves no call from a package to a function outside it.
    assert!(!proven(&PURE.select(), PURE, false));
    assert!(proven(&PURE.select(), PURE, true));
    for own in [false, true] {
        let one = "SELECT 1 INTO n FROM SYS.DUAL;";
        assert!(proven(one, unseen("NEW"), own));
        for callee in UNSEEN.map(unseen) {
            let name = callee.name;
            assert!(!proven(&callee.select(), callee, own), "{name}, own: {own}");
        }
    }
}

#[test]
fn change_requests_refuse_a_ddl_trigger_with_an_unseen_call() {
    use crate::dispatch::change_request::ddl_closure::{
        W12DdlEvent, W12DdlTriggerRequest, collect_ddl_trigger_proof,
    };
    let admitted = |callee| {
        let request =
            W12DdlTriggerRequest::new(W12DdlEvent::CreateEdition, "APP", "NEXT_ED", "FREEPDB1")
                .unwrap();
        let conn = StoredCode::new(&Arc::default(), trigger("AFTER CREATE ON SCHEMA", callee));
        block_on(async |cx| collect_ddl_trigger_proof(cx, &conn, &request).await.is_ok())
    };
    assert!(admitted(PURE));
    for name in UNSEEN {
        assert!(!admitted(unseen(name)), "{name}");
    }
}

/// A grant refuses every table with a trigger. The closure that it records and
/// compares later must be unproven as well.
#[test]
fn scoped_grants_record_no_proof_for_an_unseen_call() {
    let proven = |callee| {
        let units = trigger("BEFORE UPDATE ON APP.T FOR EACH ROW", callee);
        let conn = StoredCode::new(&request_grant::grant_state(), units);
        block_on(async |cx| {
            let cache = OracleCatalogResolverCache::new();
            let sql = "UPDATE APP.T SET STATUS = 1 WHERE ID = 1";
            let target = impact::resolve_dml_relations(cx, &conn, &cache, sql)
                .await
                .unwrap()
                .pop()
                .unwrap();
            let verbs = oraclemcp_guard::GrantVerbs::parse(&["UPDATE"]).unwrap();
            let columns = [oraclemcp_guard::ColumnIdent::new("STATUS").unwrap()].into();
            let (_, closures) =
                scoped_grant_exec::collect_target(cx, &conn, &target, &verbs, &columns)
                    .await
                    .unwrap();
            let [trigger] = closures[0].mechanisms.as_slice() else {
                panic!("one trigger: {:?}", closures[0].mechanisms);
            };
            trigger.computation == oraclemcp_guard::mutation_closure::MutationComputation::Computed
        })
    };
    assert!(proven(PURE));
    for name in UNSEEN {
        assert!(!proven(unseen(name)), "{name}");
    }
}
