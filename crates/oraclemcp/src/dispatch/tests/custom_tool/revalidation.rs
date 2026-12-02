//! Exercise activation, registry, candidate wire and audit with a mutable local dictionary.
use super::*;
use oraclemcp_audit::{AuditRecord, FileAuditSink, SigningKey};
use oraclemcp_db::mutation_closure::{MutationRoutineUse, read_pinned_mutation_routine_source};
use oraclemcp_db::{ExecuteOutcome, OracleCell, OracleRoutineArg};
use std::sync::Mutex;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
enum Change {
    #[default]
    None,
    Invalid,
    Source,
    Denied,
    Synonym,
    Repoint,
    NewHop,
    RemoteSynonym,
    PublicSynonym,
    PublicHop,
    AmbiguousTarget,
    MissingTable,
    OtherUnitTable,
    WrongTableId,
    WrongTargetType,
    Cycle,
}

impl Change {
    fn has_synonym(self) -> bool {
        !matches!(
            self,
            Self::None | Self::Invalid | Self::Source | Self::Denied
        )
    }
}

fn dependency(owner: &str, name: &str, kind: &str, id: &str) -> OracleRow {
    row(&[
        ("REFERENCED_OWNER", Some(owner)),
        ("REFERENCED_NAME", Some(name)),
        ("REFERENCED_TYPE", Some(kind)),
        ("REFERENCED_LINK_NAME", None),
        ("DEPENDENCY_TYPE", Some("HARD")),
        ("TARGET_OBJECT_ID", Some(id)),
        ("TARGET_LAST_DDL_TIME", Some("2026-01-01T00:00:00")),
        ("TARGET_STATUS", Some("VALID")),
    ])
}

#[derive(Default)]
struct Fixture {
    change: Mutex<Change>,
    duplicate_subprogram: bool,
    schema_capture: bool,
    calls: AtomicUsize,
    physical: Mutex<Option<(&'static str, &'static str)>>,
    reads: Mutex<Vec<CatalogQueryId>>,
    next_member_read: Mutex<Option<Arc<asupersync::sync::Barrier>>>,
}
struct Wire(Arc<Fixture>);

fn row(cols: &[(&str, Option<&str>)]) -> OracleRow {
    OracleRow {
        columns: cols
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    OracleCell::new("VARCHAR2", v.map(str::to_owned)),
                )
            })
            .collect(),
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for Wire {
    fn backend(&self) -> oraclemcp_db::OracleBackend {
        oraclemcp_db::OracleBackend::RustOracle
    }
    async fn ping(&self, _: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn close(&self, _: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("CALLER".into()),
            session_user: Some("CALLER".into()),
            ..Default::default()
        })
    }
    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        let change = *self.0.change.lock().unwrap();
        let bind = |i| match binds.get(i) {
            Some(OracleBind::String(s)) => s.as_str(),
            _ => "",
        };
        let Some(id) = CatalogQueryId::ALL
            .into_iter()
            .find(|q| q.spec().sql == sql)
        else {
            return Ok(Vec::new());
        };
        self.0.reads.lock().unwrap().push(id);
        Ok(match id {
            CatalogQueryId::ExecutionIdentity | CatalogQueryId::PdbIdentity => {
                let (pdb, instance) = self.0.physical.lock().unwrap().unwrap_or(("2", "free"));
                vec![row(&[
                    ("DBID", Some("1")),
                    ("CON_UID", Some(pdb)),
                    ("CON_DBID", Some(pdb)),
                    ("DB_UNIQUE_NAME", Some("FREE")),
                    ("CON_ID", Some("3")),
                    ("CON_NAME", Some("FREEPDB1")),
                    ("INSTANCE_NAME", Some(instance)),
                    ("INSTANCE_NUMBER", Some("1")),
                ])]
            }
            CatalogQueryId::SessionContext => vec![row(&[
                ("SESSION_USER", Some("CALLER")),
                ("CURRENT_SCHEMA", Some("CALLER")),
                ("EDITION_NAME", Some("ORA$BASE")),
            ])],
            CatalogQueryId::ClosureIdentity => vec![row(&[
                ("DBID", Some("42")),
                ("CONTAINER_NAME", Some("PDB")),
                ("EDITION_NAME", Some("ORA$BASE")),
            ])],
            CatalogQueryId::ClosureMemberObject => {
                let barrier = self.0.next_member_read.lock().unwrap().take();
                if let Some(barrier) = barrier {
                    barrier.wait(cx).await.unwrap();
                }
                if change == Change::Denied {
                    return Err(DbError::Query("dictionary unavailable".into()));
                }
                vec![row(&[
                    (
                        "OBJECT_ID",
                        Some(if bind(2) == "PACKAGE BODY" {
                            "31"
                        } else {
                            "30"
                        }),
                    ),
                    ("LAST_DDL_TIME", Some("2026-01-01T00:00:00")),
                    (
                        "STATUS",
                        Some(if change == Change::Invalid {
                            "INVALID"
                        } else {
                            "VALID"
                        }),
                    ),
                ])]
            }
            CatalogQueryId::Objects if self.0.schema_capture && bind(1) == "APP" => {
                vec![row(&[("OBJECT_NAME", Some("APP"))])]
            }
            CatalogQueryId::ClosureRoutineAuthid => {
                vec![
                    row(&[
                        ("AUTHID", Some("DEFINER")),
                        (
                            "SUBPROGRAM_ID",
                            Some(if bind(2) == "INC" { "1" } else { "0" }),
                        ),
                        ("OVERLOAD", None),
                    ]);
                    if self.0.duplicate_subprogram { 2 } else { 1 }
                ]
            }
            CatalogQueryId::ClosureCompilerSettings => vec![row(&[
                ("PLSQL_OPTIMIZE_LEVEL", Some("2")),
                ("PLSQL_CODE_TYPE", Some("INTERPRETED")),
                ("PLSQL_DEBUG", Some("FALSE")),
                ("PLSQL_WARNINGS", Some("DISABLE:ALL")),
                ("PLSQL_CCFLAGS", None),
                ("NLS_LENGTH_SEMANTICS", Some("BYTE")),
                ("PLSCOPE_SETTINGS", Some("IDENTIFIERS:NONE")),
            ])],
            CatalogQueryId::ClosureSource => {
                let body = if change == Change::Source {
                    "PACKAGE BODY PKG IS FUNCTION INC(PX NUMBER) RETURN NUMBER IS BEGIN RETURN PX+2; END; END;"
                } else if change.has_synonym() {
                    "PACKAGE BODY PKG IS FUNCTION INC(PX NUMBER) RETURN NUMBER IS v NICK.ID%TYPE; BEGIN v := PX; RETURN v+1; END; END;"
                } else {
                    "PACKAGE BODY PKG IS FUNCTION INC(PX NUMBER) RETURN NUMBER IS BEGIN RETURN PX+1; END; END;"
                };
                vec![row(&[
                    ("LINE", Some("1")),
                    (
                        "TEXT",
                        Some(if bind(2) == "PACKAGE BODY" {
                            body
                        } else {
                            "PACKAGE PKG AUTHID DEFINER IS FUNCTION INC(PX NUMBER) RETURN NUMBER; END;"
                        }),
                    ),
                ])]
            }
            CatalogQueryId::MemberArguments => [None, Some("PX")]
                .into_iter()
                .enumerate()
                .map(|(i, name)| {
                    row(&[
                        ("SUBPROGRAM_ID", Some("1")),
                        ("OVERLOAD", None),
                        ("POSITION", Some(if i == 0 { "0" } else { "1" })),
                        ("DATA_LEVEL", Some("0")),
                        ("ARGUMENT_NAME", name),
                        ("DATA_TYPE", Some("NUMBER")),
                        ("IN_OUT", Some(if i == 0 { "OUT" } else { "IN" })),
                    ])
                })
                .collect(),
            CatalogQueryId::ClosureDependencies
                if change.has_synonym() && bind(2) == "PACKAGE BODY" =>
            {
                let owner = if change == Change::PublicSynonym {
                    "PUBLIC"
                } else {
                    "APP"
                };
                let mut deps = vec![
                    dependency(owner, "NICK", "SYNONYM", "77"),
                    dependency("APP", "SECOND", "TABLE", "79"),
                ];
                if !matches!(change, Change::MissingTable | Change::OtherUnitTable) {
                    deps.push(dependency(
                        "APP",
                        "FIRST",
                        "TABLE",
                        if change == Change::WrongTableId {
                            "80"
                        } else {
                            "78"
                        },
                    ));
                }
                deps
            }
            CatalogQueryId::ClosureDependencies
                if change == Change::OtherUnitTable && bind(2) == "PACKAGE" =>
            {
                vec![dependency("APP", "FIRST", "TABLE", "78")]
            }
            CatalogQueryId::Synonyms
                if change.has_synonym() && ["NICK", "HOP"].contains(&bind(1)) =>
            {
                vec![row(&[
                    ("OWNER", Some(bind(0))),
                    ("SYNONYM_NAME", Some(bind(1))),
                    (
                        "OBJECT_ID",
                        Some(if bind(1) == "NICK" {
                            "77"
                        } else if change == Change::NewHop {
                            "81"
                        } else {
                            "80"
                        }),
                    ),
                    (
                        "TABLE_OWNER",
                        Some(if change == Change::PublicHop && bind(1) == "NICK" {
                            "PUBLIC"
                        } else {
                            "APP"
                        }),
                    ),
                    (
                        "TABLE_NAME",
                        Some(match (bind(1), change) {
                            ("NICK", _) | (_, Change::Cycle) => "HOP",
                            (_, Change::Repoint) => "SECOND",
                            _ => "FIRST",
                        }),
                    ),
                    (
                        "DB_LINK",
                        (change == Change::RemoteSynonym && bind(1) == "HOP").then_some("REMOTE"),
                    ),
                    ("STATUS", Some("VALID")),
                ])]
            }
            CatalogQueryId::Objects
                if change.has_synonym() && ["FIRST", "SECOND", "HOP"].contains(&bind(1)) =>
            {
                let object = row(&[
                    ("OWNER", Some(bind(0))),
                    ("OBJECT_NAME", Some(bind(1))),
                    (
                        "OBJECT_TYPE",
                        Some(match bind(1) {
                            "HOP" => "SYNONYM",
                            "FIRST" if change == Change::WrongTargetType => "VIEW",
                            _ => "TABLE",
                        }),
                    ),
                    (
                        "OBJECT_ID",
                        Some(match bind(1) {
                            "FIRST" => "78",
                            "SECOND" => "79",
                            _ if change == Change::NewHop => "81",
                            _ => "80",
                        }),
                    ),
                    ("STATUS", Some("VALID")),
                ]);
                if change == Change::AmbiguousTarget && bind(1) == "FIRST" {
                    vec![object.clone(), object]
                } else {
                    vec![object]
                }
            }
            _ => Vec::new(),
        })
    }
    async fn execute(&self, _: &Cx, sql: &str, binds: &[OracleBind]) -> Result<u64, DbError> {
        assert_eq!(sql, oraclemcp_guard::SET_TRANSACTION_READ_ONLY);
        assert!(binds.is_empty());
        Ok(0)
    }
    async fn commit(&self, _: &Cx) -> Result<(), DbError> {
        panic!("pure package committed")
    }
    async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn call_routine(
        &self,
        _: &Cx,
        sql: &str,
        _: &[OracleRoutineArg],
    ) -> Result<ExecuteOutcome, DbError> {
        assert!(sql.contains("PKG") && sql.contains("INC"));
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        Ok(ExecuteOutcome::new(
            0,
            vec![OracleCell::new("NUMBER", Some("42".into()))],
        ))
    }
}

struct Activated {
    dispatcher: Arc<OracleDispatcher>,
    fixture: Arc<Fixture>,
    log: std::path::PathBuf,
    hash: String,
    audit_key: SigningKey,
    _dir: tempfile::TempDir,
}
impl Activated {
    async fn new(cx: &Cx) -> Self {
        Self::with_declared_level(cx, None).await
    }

    async fn with_declared_level(cx: &Cx, declared_level: Option<OperatingLevel>) -> Self {
        Self::with_dictionary(cx, declared_level, Change::None).await
    }

    async fn with_dictionary(
        cx: &Cx,
        declared_level: Option<OperatingLevel>,
        change: Change,
    ) -> Self {
        Self::with_wires(cx, declared_level, change, None).await
    }

    async fn with_wires(
        cx: &Cx,
        declared_level: Option<OperatingLevel>,
        change: Change,
        isolated: Option<Arc<Fixture>>,
    ) -> Self {
        let fixture = Arc::new(Fixture::default());
        *fixture.change.lock().unwrap() = change;
        let wire = Wire(fixture.clone());
        let mut def = signed_definition().definition().clone();
        def.declared_level = declared_level.map(|level| level.as_str().to_owned());
        def.output.dbms_output.enabled = isolated.is_some();
        let mut source = read_pinned_mutation_routine_source(
            cx,
            &wire,
            "APP",
            "PKG",
            "PACKAGE BODY",
            Some("INC"),
            Some(1),
        )
        .await
        .unwrap();
        source.use_context = MutationRoutineUse::CustomToolCall;
        let effects = crate::mutation_closure::EngineMutationEffects
            .prove_package_call(cx, &wire, &source, &def.args)
            .await
            .unwrap();
        let hash = effects.proof.closure_fingerprint;
        def.closure_sha256 = Some(hash.clone());
        let key = HmacSha256Key::new(b"package-call-test-key-01234567890".to_vec()).unwrap();
        def.signature = Some(oraclemcp_core::sign(&def, &key));
        let signed = oraclemcp_core::prepare_package_definition(&def, &key).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let audit_dir = dir.path().join("audit");
        #[cfg(windows)]
        oraclemcp_audit::create_windows_private_audit_directory(&audit_dir)
            .expect("private audit directory");
        #[cfg(not(windows))]
        std::fs::create_dir(&audit_dir).expect("audit directory");
        let log = audit_dir.join("audit.jsonl");
        let audit_key = SigningKey::new("fixture", vec![5; 32]).unwrap();
        let auditor = Auditor::new(
            Box::new(FileAuditSink::open(&log).unwrap()),
            audit_key.clone(),
        );
        let level = declared_level.unwrap_or(OperatingLevel::ReadOnly);
        let mut session_level = SessionLevelState::new(level, false);
        session_level.set_current_level(level).unwrap();
        let config = OracleMcpConfig::from_toml_str(&format!(
            "[[profiles]]\nname='lab'\nconnect_string='localhost:1521/before'\nmax_level='{}'\n",
            level.as_str()
        ))
        .unwrap();
        let mut dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(wire),
            Some("lab".into()),
            session_level,
        )
        .with_profile_drain_state(ProfileDrainState::from_config(config))
        .with_auditor(Arc::new(auditor));
        if let Some(isolated) = isolated {
            dispatcher.connector = Some(Arc::new(move |_, _| {
                let wire = Wire(Arc::clone(&isolated));
                Box::pin(async move { Ok(ProfileConnectionBundle::new(Box::new(wire), None)) })
            }));
        }
        let dispatcher = Arc::new(dispatcher);
        dispatcher.state.lock(cx).await.unwrap().custom_catalog =
            ActiveCustomCatalog::new(1, CustomToolCatalog::with_pending(vec![], vec![signed]));
        let result = Self {
            dispatcher,
            fixture,
            log,
            hash,
            audit_key,
            _dir: dir,
        };
        assert!(
            result.visible(cx).await,
            "activation failed: {:?}",
            result
                .dispatcher
                .state
                .lock(cx)
                .await
                .unwrap()
                .custom_catalog
                .package_plans
        );
        result
    }
    async fn new_lane(&self, cx: &Cx) -> OracleDispatcher {
        let signed = self
            .dispatcher
            .state
            .lock(cx)
            .await
            .unwrap()
            .custom_catalog
            .package_plans["app_increment"]
            .as_ref()
            .unwrap()
            .signed
            .clone();
        let second = OracleDispatcher::new_with_profile(
            Box::new(Wire(self.fixture.clone())),
            Some("lab".into()),
        )
        .with_profile_drain_state(self.dispatcher.profile_drain.clone())
        .with_auditor(self.dispatcher.auditor.clone().unwrap());
        second.state.lock(cx).await.unwrap().custom_catalog =
            ActiveCustomCatalog::new(1, CustomToolCatalog::with_pending(vec![], vec![signed]));
        second
    }
    async fn visible(&self, cx: &Cx) -> bool {
        self.dispatcher
            .surface_state_with_cx(cx, DispatchContext::default(), McpSurfaceDetail::LevelOnly)
            .await
            .unwrap()
            .custom_catalog
            .tools
            .iter()
            .any(|d| d.name == "app_increment")
    }
    async fn call(&self, cx: &Cx) -> Result<Value, ErrorEnvelope> {
        match ToolDispatch::dispatch(
            self.dispatcher.as_ref(),
            cx,
            DispatchContext::default(),
            "app_increment",
            json!({"x":41}),
        )
        .await
        {
            Outcome::Ok(v) => Ok(v),
            Outcome::Err(e) => Err(e),
            o => panic!("dispatch outcome: {o:?}"),
        }
    }
    fn records(&self) -> Vec<AuditRecord> {
        std::fs::read_to_string(&self.log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }
}
fn run<F: std::future::Future>(f: F) -> F::Output {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(Box::pin(f))
}

#[test]
fn registered_package_preview_binds_decisive_fields_without_not_wired() {
    use oraclemcp_guard::impact_binding::{DecisiveFieldMatrixV1, check_decisive};
    run(async {
        let cx = Cx::current().unwrap();
        let activated = Activated::with_declared_level(&cx, Some(OperatingLevel::ReadWrite)).await;
        let preview = activated.call(&cx).await.unwrap();
        assert_eq!(preview["status"], "confirmation_required");
        assert!(
            preview["confirmation_token"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );
        assert!(!preview.to_string().contains(r#""not_wired""#), "{preview}");
        let binding = serde_json::from_value(preview["impact"]["binding"].clone()).unwrap();
        check_decisive(
            &binding,
            DecisiveFieldMatrixV1::required(
                &ActionKind::CustomToolCall,
                DecisiveMatrixContext::default(),
            ),
        )
        .unwrap();
        assert_eq!(activated.fixture.calls.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn confirmed_package_refuses_changed_database_destination() {
    run(async {
        let cx = Cx::current().unwrap();
        let activated = Activated::with_declared_level(&cx, Some(OperatingLevel::ReadWrite)).await;
        let token = activated.call(&cx).await.unwrap()["confirmation_token"]
            .as_str()
            .unwrap()
            .to_owned();
        for physical in [("3", "free"), ("2", "peer")] {
            activated.fixture.reads.lock().unwrap().clear();
            *activated.fixture.physical.lock().unwrap() = Some(physical);
            let result = ToolDispatch::dispatch(
                activated.dispatcher.as_ref(),
                &cx,
                DispatchContext::default(),
                "app_increment",
                json!({"x":41,"confirm":token}),
            )
            .await;
            let Outcome::Err(error) = result else {
                panic!("changed destination admitted: {result:?}")
            };
            assert_eq!(
                error.error_class,
                ErrorClass::RepreviewRequired,
                "{error:?}"
            );
            assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
            assert_eq!(activated.fixture.calls.load(Ordering::SeqCst), 0);
            assert_eq!(
                *activated.fixture.reads.lock().unwrap(),
                [CatalogQueryId::ExecutionIdentity]
            );
        }
        activated.fixture.reads.lock().unwrap().clear();
        *activated.fixture.physical.lock().unwrap() = None;
        let result = ToolDispatch::dispatch(
            activated.dispatcher.as_ref(),
            &cx,
            DispatchContext::default(),
            "app_increment",
            json!({"x":41,"confirm":token}),
        )
        .await;
        assert!(matches!(result, Outcome::Ok(_)), "{result:?}");
        assert_eq!(activated.fixture.calls.load(Ordering::SeqCst), 1);
        let reads = activated.fixture.reads.lock().unwrap();
        assert_eq!(reads.first(), Some(&CatalogQueryId::ExecutionIdentity));
        assert!(reads.contains(&CatalogQueryId::ClosureMemberObject));
    });
}

#[test]
fn confirmed_package_checks_isolated_destination_before_any_target_read() {
    run(async {
        let cx = Cx::current().unwrap();
        let other = Arc::new(Fixture::default());
        *other.physical.lock().unwrap() = Some(("2", "peer"));
        let activated = Activated::with_wires(
            &cx,
            Some(OperatingLevel::ReadWrite),
            Change::None,
            Some(other.clone()),
        )
        .await;
        let token = activated.call(&cx).await.unwrap()["confirmation_token"]
            .as_str()
            .unwrap()
            .to_owned();
        let reply = ToolDispatch::dispatch(
            activated.dispatcher.as_ref(),
            &cx,
            DispatchContext::default(),
            "app_increment",
            json!({"x":41, "confirm":token}),
        )
        .await;
        let Outcome::Err(error) = reply else {
            panic!("isolated destination changed: {reply:?}")
        };
        assert_eq!(
            error.error_class,
            ErrorClass::RepreviewRequired,
            "{error:?}"
        );
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        assert_eq!(
            *other.reads.lock().unwrap(),
            [CatalogQueryId::ExecutionIdentity]
        );
        assert_eq!(other.calls.load(Ordering::SeqCst), 0);
        assert_eq!(activated.fixture.calls.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn isolated_ddl_wire_rechecks_its_own_destination_before_the_package_call() {
    run(async {
        let cx = Cx::current().unwrap();
        let activated = Activated::with_declared_level(&cx, Some(OperatingLevel::Ddl)).await;
        let preview = activated.call(&cx).await.unwrap();
        let state = activated.dispatcher.state.lock(&cx).await.unwrap();
        let binding = grant_binding_for_context(&state, DispatchContext::default());
        let subject = process_audit_subject();
        let ctx =
            package_guard_test_context(&activated.dispatcher, &state, &cx, &binding, &subject);
        let mut plan = state.custom_catalog.package_plans["app_increment"]
            .as_ref()
            .unwrap()
            .clone();
        plan.effects =
            oraclemcp_guard::RoutineEffectsV1::new([oraclemcp_guard::RoutineEffect::Ddl]);
        let args = package_call_args(&plan, &json!({"x":41,"commit":true})).unwrap();
        let impact: oraclemcp_guard::ImpactBindingV1 =
            serde_json::from_value(preview["impact"]["binding"].clone()).unwrap();
        let FieldStatus::Computed {
            value: execution_identity,
        } = impact.decisive.action_fields[&DecisiveField::ExecutionIdentity]
        else {
            panic!("preview has no physical identity")
        };
        let confirmation = ConfirmedPackageCall {
            reference: preview["confirmation_token"].as_str().unwrap().into(),
            execution_identity,
        };
        let material = oraclemcp_guard::GrantMaterial::new(&plan.wrapper.sql, &impact).unwrap();
        let other = Arc::new(Fixture::default());
        *other.physical.lock().unwrap() = Some(("2", "peer"));
        let error = run_package_wire(
            &ctx,
            &Wire(other.clone()),
            &plan,
            &args,
            &material,
            Some(&confirmation),
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        let missing = run_package_wire(
            &ctx,
            &Wire(other.clone()),
            &plan,
            &args,
            &material,
            None,
            false,
        )
        .await
        .expect_err("a write needs its approved physical destination");
        assert_eq!(missing.error_class, ErrorClass::RepreviewRequired);
        assert_eq!(
            missing.statement_outcome,
            Some(StatementOutcome::NotStarted)
        );
        assert_eq!(other.calls.load(Ordering::SeqCst), 0);
        assert_eq!(activated.fixture.calls.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn audit_entry_carries_closure_hash() {
    run(async {
        let cx = Cx::current().unwrap();
        let a = Activated::new(&cx).await;
        assert_eq!(a.call(&cx).await.unwrap()["rows"][0]["result"], "42");
        assert_eq!(a.fixture.calls.load(Ordering::SeqCst), 1);
        let records: Vec<_> = a
            .records()
            .into_iter()
            .filter(|r| r.tool == "app_increment")
            .collect();
        assert_eq!(records.len(), 2);
        for mut r in records {
            assert!(r.hash_is_valid());
            assert!(r.signature_is_valid(&a.audit_key));
            let evidence = r
                .db_evidence
                .as_mut()
                .unwrap()
                .custom_tool
                .as_mut()
                .unwrap();
            assert_eq!(evidence.closure_sha256, a.hash);
            assert!(evidence.quarantine.is_none());
            evidence.closure_sha256 = "b".repeat(64);
            assert!(!r.hash_is_valid());
        }
    });
}

async fn check_drift(change: Change, expected: CustomToolQuarantine) {
    let cx = Cx::current().unwrap();
    let initial = if change == Change::Repoint {
        Change::Synonym
    } else {
        Change::None
    };
    let a = Activated::with_dictionary(&cx, None, initial).await;
    *a.fixture.change.lock().unwrap() = change;
    let err = a.call(&cx).await.unwrap_err();
    assert_eq!(err.error_class, ErrorClass::CustomToolQuarantined);
    assert_eq!(err.custom_tool_quarantine, Some(expected));
    assert_eq!(err.statement_outcome, Some(StatementOutcome::NotStarted));
    assert!(!a.visible(&cx).await);
    *a.fixture.change.lock().unwrap() = Change::None;
    assert_eq!(a.call(&cx).await.unwrap_err(), err);
    assert_eq!(a.fixture.calls.load(Ordering::SeqCst), 0);
    let records: Vec<_> = a
        .records()
        .into_iter()
        .filter(|r| r.tool == "custom_tool_quarantine")
        .collect();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert!(record.hash_is_valid());
    assert!(record.signature_is_valid(&a.audit_key));
    assert_eq!(record.decision, AuditDecision::Blocked);
    assert_eq!(record.outcome, AuditOutcome::Failed);
    let meta = record
        .db_evidence
        .as_ref()
        .unwrap()
        .custom_tool
        .as_ref()
        .unwrap();
    assert_eq!(
        (&meta.name, &meta.closure_sha256, meta.quarantine),
        (&"app_increment".to_string(), &a.hash, Some(expected))
    );
}
#[test]
fn recheck_invalid_member_quarantines() {
    run(check_drift(
        Change::Invalid,
        CustomToolQuarantine {
            reason: ClosureDriftReason::Unknown,
            component: ClosureComponent::Member,
        },
    ));
}

async fn diagnose_one(
    cx: &Cx,
    conn: &dyn OracleConnection,
    definition: &SignedPackageDefinition,
    ceiling: OperatingLevel,
    masked: bool,
    strict: bool,
    timeout: Option<Duration>,
) -> Option<CustomToolReason> {
    OracleDispatcher::diagnose_packages(
        cx,
        conn,
        std::slice::from_ref(definition),
        ceiling,
        masked,
        strict,
        timeout,
    )
    .await
    .unwrap()
    .pop()
    .map(|finding| finding.reason)
}

#[test]
fn doctor_uses_served_activation_proof_without_calling_the_member() {
    run(async {
        let cx = Cx::current().unwrap();
        let signed = signed_definition();
        let key = HmacSha256Key::new(b"package-call-test-key-01234567890".to_vec()).unwrap();
        let sign = |def: &mut oraclemcp_core::CustomToolDef| {
            def.signature = Some(oraclemcp_core::sign(def, &key));
            oraclemcp_core::prepare_package_definition(def, &key).unwrap()
        };
        let mut missing = signed.definition().clone();
        missing.routine.as_mut().unwrap().subprogram_id = 100;
        let missing = sign(&mut missing);
        for (def, change, ambiguous, capture, masked, expected) in [
            (
                &signed,
                Change::Invalid,
                false,
                false,
                false,
                CustomToolReason::InvalidMember,
            ),
            (
                &signed,
                Change::Denied,
                false,
                false,
                false,
                CustomToolReason::ClosureUnproven,
            ),
            (
                &signed,
                Change::None,
                true,
                false,
                false,
                CustomToolReason::AmbiguousOverload,
            ),
            (
                &missing,
                Change::None,
                false,
                false,
                false,
                CustomToolReason::UnresolvedOverload,
            ),
            (
                &signed,
                Change::None,
                false,
                true,
                false,
                CustomToolReason::NameCapture,
            ),
            (
                &signed,
                Change::None,
                false,
                false,
                true,
                CustomToolReason::MaskedOutput,
            ),
        ] {
            let fixture = Arc::new(Fixture {
                change: Mutex::new(change),
                duplicate_subprogram: ambiguous,
                schema_capture: capture,
                ..Default::default()
            });
            let actual = diagnose_one(
                &cx,
                &Wire(fixture.clone()),
                def,
                OperatingLevel::Admin,
                masked,
                false,
                None,
            )
            .await;
            assert_eq!(actual, Some(expected));
            assert_eq!(fixture.calls.load(Ordering::SeqCst), 0);
        }
        let a = Activated::with_declared_level(&cx, Some(OperatingLevel::Ddl)).await;
        let wire = Wire(a.fixture.clone());
        let pin = diagnose_one(
            &cx,
            &wire,
            &signed,
            OperatingLevel::Admin,
            false,
            false,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            pin,
            CustomToolReason::ClosureHashMismatch {
                observed_sha256: a.hash.clone()
            }
        );
        let mut high = signed.definition().clone();
        high.closure_sha256 = Some(a.hash);
        high.declared_level = Some("DDL".into());
        let high = sign(&mut high);
        assert_eq!(
            diagnose_one(
                &cx,
                &wire,
                &high,
                OperatingLevel::ReadWrite,
                false,
                false,
                None
            )
            .await,
            Some(CustomToolReason::AboveMaxLevel)
        );
        assert_eq!(
            diagnose_one(&cx, &wire, &high, OperatingLevel::Ddl, false, false, None).await,
            None
        );
        assert_eq!(a.fixture.calls.load(Ordering::SeqCst), 0);
    });
}
#[test]
fn recheck_stale_source_hash_quarantines() {
    run(check_drift(
        Change::Source,
        CustomToolQuarantine {
            reason: ClosureDriftReason::Stale,
            component: ClosureComponent::Member,
        },
    ));
}
#[test]
fn recheck_unknown_on_missing_privilege_quarantines() {
    run(check_drift(
        Change::Denied,
        CustomToolQuarantine {
            reason: ClosureDriftReason::Unknown,
            component: ClosureComponent::Catalog,
        },
    ));
}

#[test]
fn recheck_repointed_synonym_quarantines() {
    run(check_drift(
        Change::Repoint,
        CustomToolQuarantine {
            reason: ClosureDriftReason::Stale,
            component: ClosureComponent::Dependency,
        },
    ));
}

#[test]
fn private_table_synonym_runs_and_signs_every_hop() {
    run(async {
        let cx = Cx::current().unwrap();
        let active = Activated::with_dictionary(&cx, None, Change::Synonym).await;
        assert_eq!(active.call(&cx).await.unwrap()["rows"][0]["result"], "42");
        assert_eq!(active.fixture.calls.load(Ordering::SeqCst), 1);
        for change in [Change::NewHop, Change::Repoint] {
            let changed = Activated::with_dictionary(&cx, None, change).await;
            assert_ne!(
                active.hash, changed.hash,
                "signed chain did not bind {change:?}"
            );
        }
    });
}

#[test]
#[ignore = "requires a disposable local Oracle schema with CREATE TABLE, SYNONYM and PROCEDURE"]
fn native_private_table_synonym_activates_and_repoint_quarantines() {
    use oraclemcp_audit::MemoryAuditSink;
    use oraclemcp_db::{OracleConnectOptions, RustOracleConnection};
    let options = OracleConnectOptions {
        connect_string: std::env::var("ORACLEMCP_TEST_DSN").unwrap(),
        username: Some(std::env::var("ORACLEMCP_TEST_USER").unwrap()),
        password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").unwrap()),
        call_timeout: Some(Duration::from_secs(20)),
        ..Default::default()
    };
    assert!(
        options.connect_string.starts_with("localhost:")
            || options.connect_string.starts_with("127.0.0.1:")
    );
    let reactor = asupersync::runtime::reactor::create_reactor().unwrap();
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(reactor)
        .build()
        .unwrap();
    let case = async move {
        let cx = Cx::current().unwrap();
        let setup = RustOracleConnection::connect(&cx, options.clone())
            .await
            .unwrap();
        let owner = setup.describe(&cx).await.unwrap().session_user.unwrap();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_micros();
        let first = format!("OMCP_SA_{nonce:X}");
        let second = format!("OMCP_SB_{nonce:X}");
        let nick = format!("OMCP_SN_{nonce:X}");
        let pkg = format!("OMCP_SP_{nonce:X}");
        let mut cleanup = Vec::new();
        let check = async {
            for (create, drop) in [
                (
                    format!("CREATE TABLE {first}(ID NUMBER)"),
                    format!("DROP TABLE {first} PURGE"),
                ),
                (
                    format!("CREATE TABLE {second}(ID NUMBER)"),
                    format!("DROP TABLE {second} PURGE"),
                ),
                (
                    format!("CREATE SYNONYM {nick} FOR {first}"),
                    format!("DROP SYNONYM {nick}"),
                ),
                (
                    format!(
                        "CREATE PACKAGE {pkg} AUTHID DEFINER AS FUNCTION F RETURN NUMBER; END;"
                    ),
                    format!("DROP PACKAGE {pkg}"),
                ),
            ] {
                setup
                    .execute(&cx, &create, &[])
                    .await
                    .map_err(|e| e.to_string())?;
                cleanup.push(drop);
            }
            let body = format!(
                "CREATE PACKAGE BODY {pkg} AS FUNCTION F RETURN NUMBER IS \
                v {nick}.ID%TYPE; a {first}.ID%TYPE; b {second}.ID%TYPE; \
                BEGIN v := 40; a := 1; b := 1; RETURN v+a+b; END; END;"
            );
            setup
                .execute(&cx, &body, &[])
                .await
                .map_err(|e| e.to_string())?;
            let tool = "local_synonym_probe";
            let signed =
                guard_native_signed(&cx, &setup, &owner, &pkg, "F", tool, Some("NUMBER")).await?;
            let calls = Arc::new(SyncMutex::new(Vec::new()));
            let conn = ObservedNativeConnection {
                inner: RustOracleConnection::connect(&cx, options)
                    .await
                    .map_err(|e| e.to_string())?,
                calls: calls.clone(),
                closes: Default::default(),
            };
            let dispatcher = OracleDispatcher::new_with_profile(Box::new(conn), Some("lab".into()))
                .with_auditor(Arc::new(Auditor::new(
                    Box::new(MemoryAuditSink::new()),
                    SigningKey::new("synonym", vec![5; 32]).unwrap(),
                )));
            dispatcher.state.lock(&cx).await.unwrap().custom_catalog =
                ActiveCustomCatalog::new(1, CustomToolCatalog::with_pending(vec![], vec![signed]));
            let visible = async || {
                Ok::<_, String>(
                    dispatcher
                        .surface_state_with_cx(
                            &cx,
                            DispatchContext::default(),
                            McpSurfaceDetail::LevelOnly,
                        )
                        .await
                        .map_err(|e| e.message)?
                        .custom_catalog
                        .tools
                        .iter()
                        .any(|d| d.name == tool),
                )
            };
            if !visible().await? {
                return Err("synonym-dependent package was not activated".into());
            }
            {
                let state = dispatcher.state.lock(&cx).await.unwrap();
                let (_, facts) = state.custom_catalog.package_plans[tool]
                    .as_ref()
                    .map_err(|e| e.message.clone())?
                    .catalog_facts
                    .as_ref()
                    .unwrap();
                if !facts.dependencies.iter().any(|dep| {
                    dep.name == nick
                        && dep
                            .synonym_chain
                            .last()
                            .is_some_and(|(o, n, _)| o == &owner && n == &first)
                }) {
                    return Err("activated package has no synonym-to-table fact".into());
                }
            }
            let value = native_dispatch(&dispatcher, &cx, tool, json!({})).await?;
            if value["rows"][0]["result"] != "42" || calls.lock().unwrap().len() != 1 {
                return Err(format!("expected one call returning 42: {value}"));
            }
            setup
                .execute(
                    &cx,
                    &format!("CREATE OR REPLACE SYNONYM {nick} FOR {second}"),
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?;
            let call = ToolDispatch::dispatch(
                &dispatcher,
                &cx,
                DispatchContext::default(),
                tool,
                json!({}),
            )
            .await;
            if !matches!(call, Outcome::Err(ref e) if e.error_class == ErrorClass::CustomToolQuarantined && e.statement_outcome == Some(StatementOutcome::NotStarted))
                || visible().await?
                || calls.lock().unwrap().len() != 1
            {
                return Err(format!(
                    "repoint failed to quarantine before calling: {call:?}"
                ));
            }
            Ok(())
        };
        let result: Result<(), String> = Box::pin(check).await;
        for drop in cleanup.iter().rev() {
            setup.execute(&cx, drop, &[]).await.unwrap();
        }
        setup.close(&cx).await.unwrap();
        result.unwrap();
    };
    runtime.block_on(Box::pin(case));
}

#[test]
fn private_table_synonym_refuses_unproven_activation() {
    run(async {
        let cx = Cx::current().unwrap();
        let active = Activated::with_dictionary(&cx, None, Change::Synonym).await;
        for change in [
            Change::PublicSynonym,
            Change::PublicHop,
            Change::RemoteSynonym,
            Change::Cycle,
            Change::AmbiguousTarget,
            Change::MissingTable,
            Change::OtherUnitTable,
            Change::WrongTableId,
            Change::WrongTargetType,
        ] {
            *active.fixture.change.lock().unwrap() = change;
            let lane = active.new_lane(&cx).await;
            let surface = lane
                .surface_state_with_cx(&cx, DispatchContext::default(), McpSurfaceDetail::LevelOnly)
                .await
                .unwrap();
            assert!(
                !surface
                    .custom_catalog
                    .tools
                    .iter()
                    .any(|tool| tool.name == "app_increment"),
                "{change:?}"
            );
            let state = lane.state.lock(&cx).await.unwrap();
            let error = state.custom_catalog.package_plans["app_increment"]
                .as_ref()
                .unwrap_err();
            assert_eq!(
                error.error_class,
                ErrorClass::ForbiddenStatement,
                "{change:?}"
            );
            assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
            assert!(
                error.message.starts_with("CUSTOM_TOOL_CLOSURE_UNPROVEN:"),
                "{change:?}: {error:?}"
            );
        }
        assert_eq!(active.fixture.calls.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn quarantined_tool_hidden_and_refused() {
    let a = run(async { Activated::new(&Cx::current().unwrap()).await });
    let registry = ToolRegistry::new();
    let caps = oraclemcp_core::CapabilitiesReport::new(
        "test",
        vec![],
        OperatingLevel::ReadOnly,
        oraclemcp_core::FeatureTiers {
            live_db: true,
            engine: true,
            http_transport: false,
        },
    );
    let server = oraclemcp_core::OracleMcpServer::new("test", registry, caps, a.dispatcher.clone());
    let ctx = DispatchContext::default().with_notification_owners("client", "stream");
    let request = |method, params: Value| {
        server
            .handle_jsonrpc_request_with_context(
                json!({"jsonrpc":"2.0", "id":1, "method":method, "params":params}),
                None,
                ctx,
            )
            .unwrap()
    };
    let listed = || {
        request("tools/list", json!({}))["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "app_increment")
    };
    let call = || {
        request(
            "tools/call",
            json!({"name":"app_increment","arguments":{"x":41}}),
        )
    };
    let current_gate = || {
        request(
            "tools/call",
            json!({"name":"oracle_capabilities","arguments":{"detail_level":"compact"}}),
        )["result"]["structuredContent"]["package_quarantines"]
            .clone()
    };
    assert_eq!(current_gate(), json!({"app_increment":null}));
    assert!(listed());
    assert!(server.drain_server_notifications("stream").is_empty());
    *a.fixture.change.lock().unwrap() = Change::Source;
    let refused = call();
    assert_eq!(
        refused["result"]["structuredContent"]["error_class"], "CUSTOM_TOOL_QUARANTINED",
        "{refused}"
    );
    let notifications = server.drain_server_notifications("stream");
    assert_eq!(notifications.len(), 1);
    assert_eq!(
        notifications[0]["method"],
        "notifications/tools/list_changed"
    );
    assert_eq!(
        current_gate(),
        json!({"app_increment":refused["result"]["structuredContent"]["custom_tool_quarantine"]})
    );
    assert!(!listed());
    *a.fixture.change.lock().unwrap() = Change::None;
    assert_eq!(
        call()["result"]["structuredContent"],
        refused["result"]["structuredContent"]
    );
    assert!(server.drain_server_notifications("stream").is_empty());
    assert_eq!(a.fixture.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn quarantine_is_atomic_under_concurrent_calls() {
    use std::task::{Context, Waker};
    run(async {
        let cx = Cx::current().unwrap();
        let a = Activated::new(&cx).await;
        let second = a.new_lane(&cx).await;
        let snapshot = second
            .surface_state_with_cx(&cx, DispatchContext::default(), McpSurfaceDetail::LevelOnly)
            .await
            .unwrap();
        assert!(
            snapshot
                .custom_catalog
                .tools
                .iter()
                .any(|tool| tool.name == "app_increment")
        );
        let barrier = Arc::new(asupersync::sync::Barrier::new(2));
        *a.fixture.next_member_read.lock().unwrap() = Some(barrier.clone());
        *a.fixture.change.lock().unwrap() = Change::Invalid;
        let mut first_call = Box::pin(a.call(&cx));
        let mut poll_context = Context::from_waker(Waker::noop());
        assert!(first_call.as_mut().poll(&mut poll_context).is_pending());
        assert_eq!(barrier.telemetry_snapshot(0).waiter_count, 1);
        let mut second_call = Box::pin(ToolDispatch::dispatch(
            &second,
            &cx,
            DispatchContext::default(),
            "app_increment",
            json!({"x":41}),
        ));
        assert!(second_call.as_mut().poll(&mut poll_context).is_pending());
        barrier.wait(&cx).await.unwrap();
        let err = first_call.await.unwrap_err();
        assert_eq!(err.error_class, ErrorClass::CustomToolQuarantined);
        *a.fixture.change.lock().unwrap() = Change::None;
        match second_call.await {
            Outcome::Err(second_err) => assert_eq!(second_err, err),
            other => panic!("second lane crossed quarantine: {other:?}"),
        }
        assert_eq!(a.fixture.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            a.records()
                .iter()
                .filter(|r| r.tool == "custom_tool_quarantine")
                .count(),
            1
        );
    });
}

#[test]
fn quarantine_requires_successful_new_generation_activation() {
    run(async {
        let cx = Cx::current().unwrap();
        let a = Activated::new(&cx).await;
        let gate = a
            .dispatcher
            .profile_drain
            .package_runs
            .gate("lab", "app_increment");
        *a.fixture.change.lock().unwrap() = Change::Source;
        let refusal = a.call(&cx).await.unwrap_err();
        let blocked = gate.quarantine().unwrap();
        assert_eq!(Some(blocked.1), refusal.custom_tool_quarantine);
        *a.fixture.change.lock().unwrap() = Change::None;
        let same_generation = a.new_lane(&cx).await;
        let activate = async |lane: &OracleDispatcher| {
            lane.surface_state_with_cx(&cx, DispatchContext::default(), McpSurfaceDetail::LevelOnly)
                .await
                .unwrap()
                .custom_catalog
                .tools
                .iter()
                .any(|tool| tool.name == "app_increment")
        };
        assert!(!activate(&same_generation).await);
        assert_eq!(gate.quarantine(), Some(blocked));

        let old = a.dispatcher.profile_drain.accepted_config().unwrap();
        let new = OracleMcpConfig::from_toml_str(
            "[[profiles]]\nname='lab'\nconnect_string='localhost:1521/after'\n",
        )
        .unwrap();
        a.dispatcher
            .profile_drain
            .apply_config_reload_plan(&ConfigReloadPlan::between(&old, &new), &old, &new)
            .unwrap();
        *a.fixture.change.lock().unwrap() = Change::Source;
        let failed = a.new_lane(&cx).await;
        assert!(!activate(&failed).await);
        assert_eq!(gate.quarantine(), Some(blocked));
        *a.fixture.change.lock().unwrap() = Change::None;
        let recovered = a.new_lane(&cx).await;
        assert!(activate(&recovered).await);
        assert_eq!(gate.quarantine(), None);
        let result = ToolDispatch::dispatch(
            &recovered,
            &cx,
            DispatchContext::default(),
            "app_increment",
            json!({"x":41}),
        )
        .await;
        assert!(matches!(result, Outcome::Ok(v) if v["rows"][0]["result"] == "42"));
        assert_eq!(a.fixture.calls.load(Ordering::SeqCst), 1);
    });
}
