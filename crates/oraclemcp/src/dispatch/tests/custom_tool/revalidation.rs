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
}

#[derive(Default)]
struct Fixture {
    change: Mutex<Change>,
    calls: AtomicUsize,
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
        Ok(match id {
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
            CatalogQueryId::ClosureRoutineAuthid => vec![row(&[
                ("AUTHID", Some("DEFINER")),
                (
                    "SUBPROGRAM_ID",
                    Some(if bind(2) == "INC" { "1" } else { "0" }),
                ),
                ("OVERLOAD", None),
            ])],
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
                if matches!(change, Change::Synonym | Change::Repoint)
                    && bind(2) == "PACKAGE BODY" =>
            {
                vec![row(&[
                    ("REFERENCED_OWNER", Some("APP")),
                    ("REFERENCED_NAME", Some("NICK")),
                    ("REFERENCED_TYPE", Some("SYNONYM")),
                    ("REFERENCED_LINK_NAME", None),
                    ("DEPENDENCY_TYPE", Some("HARD")),
                    ("TARGET_OBJECT_ID", Some("77")),
                    ("TARGET_LAST_DDL_TIME", Some("2026-01-01T00:00:00")),
                    ("TARGET_STATUS", Some("VALID")),
                ])]
            }
            CatalogQueryId::Synonyms if bind(0) == "APP" && bind(1) == "NICK" => vec![row(&[
                ("OWNER", Some("APP")),
                ("SYNONYM_NAME", Some("NICK")),
                ("TABLE_OWNER", Some("APP")),
                (
                    "TABLE_NAME",
                    Some(if change == Change::Repoint {
                        "SECOND"
                    } else {
                        "FIRST"
                    }),
                ),
                ("DB_LINK", None),
                ("STATUS", Some("VALID")),
            ])],
            CatalogQueryId::Objects
                if bind(0) == "APP" && ["FIRST", "SECOND"].contains(&bind(1)) =>
            {
                vec![row(&[
                    ("OWNER", Some("APP")),
                    ("OBJECT_NAME", Some(bind(1))),
                    ("OBJECT_TYPE", Some("TABLE")),
                    (
                        "OBJECT_ID",
                        Some(if bind(1) == "FIRST" { "78" } else { "79" }),
                    ),
                    ("STATUS", Some("VALID")),
                ])]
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
        let fixture = Arc::new(Fixture::default());
        let wire = Wire(fixture.clone());
        let mut def = signed_definition().definition().clone();
        def.declared_level = declared_level.map(|level| level.as_str().to_owned());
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
        let log = dir.path().join("audit.jsonl");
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
        let dispatcher = Arc::new(
            OracleDispatcher::new_with_profile_level(
                Box::new(wire),
                Some("lab".into()),
                session_level,
            )
            .with_profile_drain_state(ProfileDrainState::from_config(config))
            .with_auditor(Arc::new(auditor)),
        );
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
    let a = Activated::new(&cx).await;
    if change == Change::Repoint {
        // Initial engine activation with a synonym belongs to mg1vn. Supply its
        // activation-time graph snapshot through the same bounded fact reader.
        *a.fixture.change.lock().unwrap() = Change::Synonym;
        let mut state = a.dispatcher.state.lock(&cx).await.unwrap();
        let plan = state
            .custom_catalog
            .package_plans
            .get_mut("app_increment")
            .unwrap()
            .as_mut()
            .unwrap();
        let (closure, baseline) = plan.catalog_facts.as_mut().unwrap();
        *baseline =
            oraclemcp_db::extract_closure_facts(&cx, &Wire(a.fixture.clone()), closure, None)
                .await
                .unwrap();
        assert!(
            baseline
                .dependencies
                .iter()
                .any(|d| !d.synonym_chain.is_empty())
        );
    }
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
