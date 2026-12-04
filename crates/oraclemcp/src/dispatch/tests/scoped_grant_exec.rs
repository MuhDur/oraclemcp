use super::*;
use asupersync::runtime::RuntimeBuilder;
use oraclemcp_audit::{FileAuditSink, SigningKey};
use oraclemcp_db::{OracleConnectOptions, RustOracleConnection};
use oraclemcp_guard::scoped_grant::admission::admit_grant_target;
use oraclemcp_guard::{
    ClosureFingerprints, EffectiveCeiling, GrantComparison, GrantLimits, GrantOp, GrantOperand,
    GrantPredicateV1, GrantValue, GrantVerbs, LastDdlTime, ScopedGrantRequest, SqlPolicyConfig,
    SqlPolicyEffectConfig, SqlPolicyMatchConfig, SqlPolicyRuleConfig, SqlPolicyVerb,
};

fn run<F: Future<Output = ()>>(future: F) {
    let reactor = asupersync::runtime::reactor::create_reactor().unwrap();
    RuntimeBuilder::current_thread()
        .with_reactor(reactor)
        .build()
        .unwrap()
        .block_on(Box::pin(future));
}

struct AuditFile {
    _dir: tempfile::TempDir,
    log: PathBuf,
    auditor: Arc<Auditor>,
}
impl AuditFile {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let audit_dir = dir.path().join("audit");
        #[cfg(windows)]
        oraclemcp_audit::create_windows_private_audit_directory(&audit_dir)
            .expect("create private audit directory");
        #[cfg(not(windows))]
        std::fs::create_dir(&audit_dir).expect("create audit directory");
        let log = audit_dir.join("audit.jsonl");
        let auditor = Arc::new(Auditor::new(
            Box::new(FileAuditSink::open(&log).unwrap()),
            SigningKey::new("grant_test", vec![4; 32]).unwrap(),
        ));
        Self {
            _dir: dir,
            log,
            auditor,
        }
    }
    fn usages(&self) -> Vec<AuditGrantUse> {
        std::fs::read_to_string(&self.log)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<oraclemcp_audit::AuditRecord>(line).unwrap())
            .filter_map(|record| {
                assert!(record.hash_is_valid());
                record.db_evidence?.grant_use
            })
            .collect()
    }
}

fn tenant_predicate() -> GrantPredicateV1 {
    GrantPredicateV1::new(vec![GrantComparison {
        column: ColumnIdent::new("TENANT_ID").unwrap(),
        op: GrantOp::Eq,
        operand: GrantOperand::Single(GrantValue::number("7").unwrap()),
    }])
}

fn scoped(
    binding: ExecGrantBinding,
    target: GrantTargetIdentity,
    closure: ClosureFingerprints,
    ddl: LastDdlTime,
    allow_commit: bool,
    row_predicate: GrantPredicateV1,
) -> ScopedGrant {
    ScopedGrant::new(
        ScopedGrantRequest {
            profile: "dev".into(),
            binding,
            verbs: vec!["UPDATE".into()],
            target,
            columns: BTreeSet::from([ColumnIdent::new("STATUS").unwrap()]),
            row_predicate,
            limits: GrantLimits {
                max_rows_per_statement: 5,
                max_statements: 10,
                max_total_rows: 5,
            },
            ttl: Duration::from_secs(300),
            commit_allowed: allow_commit,
            closure,
            last_ddl_time: ddl,
        },
        EffectiveCeiling {
            profile_max_level: OperatingLevel::ReadWrite,
            oauth_ceiling: None,
        },
        false,
        &SCOPED_GRANT_KEY,
    )
    .unwrap()
}

fn dispatcher(conn: Box<dyn OracleConnection>, audit: &AuditFile) -> OracleDispatcher {
    OracleDispatcher::new_with_profile_level(
        conn,
        Some("dev".into()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
    )
    .with_auditor(audit.auditor.clone())
    .with_request_timeout(Some(Duration::from_secs(90)))
}

async fn call(cx: &Cx, dispatcher: &OracleDispatcher, args: Value) -> Result<Value, ErrorEnvelope> {
    dispatch_tool(cx, dispatcher, "oracle_execute", args).await
}

async fn dispatch_tool(
    cx: &Cx,
    dispatcher: &OracleDispatcher,
    tool: &str,
    args: Value,
) -> Result<Value, ErrorEnvelope> {
    dispatcher
        .dispatch_with_cx_inner(
            cx,
            DispatchContext::default(),
            tool,
            args,
            &std::cell::Cell::new(false),
        )
        .await
}

fn reference(state: &DispatcherState, grant: ScopedGrant) -> (String, String) {
    let digest = grant.scope_digest();
    let binding = grant.binding().clone();
    let id = state.scoped_grants.issue(grant).unwrap();
    let reference = SignedGrantRef::sign(&SCOPED_GRANT_KEY, &id, &binding, &digest);
    (id, reference.as_str().to_owned())
}

fn fake_target() -> GrantTargetIdentity {
    GrantTargetIdentity {
        owner: "APP".into(),
        object_name: "ORDERS".into(),
        object_id: 88,
        data_object_id: Some(88),
        container: GrantContainer {
            con_id: 3,
            con_uid: 23,
        },
        edition: None,
        catalog_generation: oraclemcp_guard::CatalogGeneration(1),
        resolved_via: None,
    }
}

#[derive(Default)]
struct Calls {
    identity: SyncMutex<Option<OracleRow>>,
    /// When set, the session-context catalog query answers this row.
    session_context: SyncMutex<Option<OracleRow>>,
    events: SyncMutex<Vec<String>>,
    fail_clear: std::sync::atomic::AtomicBool,
    affected: u64,
}

#[derive(Clone)]
struct Recording(Arc<Calls>);

#[async_trait::async_trait(?Send)]
impl OracleConnection for Recording {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _: &Cx) -> Result<OracleConnectionInfo, DbError> {
        panic!("unexpected describe")
    }
    async fn query_rows(
        &self,
        _: &Cx,
        sql: &str,
        _: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if sql == CatalogQueryId::ExecutionIdentity.spec().sql {
            self.0.events.lock().unwrap().push("identity".into());
            return Ok(self
                .0
                .identity
                .lock()
                .unwrap()
                .clone()
                .into_iter()
                .collect());
        }
        if sql == CatalogQueryId::SessionContext.spec().sql
            && let Some(row) = self.0.session_context.lock().unwrap().clone()
        {
            self.0.events.lock().unwrap().push("session_context".into());
            return Ok(vec![row]);
        }
        panic!("unexpected query")
    }
    async fn execute(&self, _: &Cx, sql: &str, _: &[OracleBind]) -> Result<u64, DbError> {
        self.0.events.lock().unwrap().push(sql.into());
        Ok(self.0.affected)
    }
    async fn commit(&self, _: &Cx) -> Result<(), DbError> {
        self.0.events.lock().unwrap().push("COMMIT".into());
        Ok(())
    }
    async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
        self.0.events.lock().unwrap().push("ROLLBACK".into());
        if self
            .0
            .fail_clear
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(DbError::ConnectionLost("test cleanup".into()));
        }
        Ok(())
    }
}

#[test]
fn grant_use_refuses_database_destination_drift_before_count_or_update() {
    run(async {
        let cx = Cx::current().unwrap();
        let physical = |pdb, instance| OracleRow {
            columns: [
                ("DBID", "1"),
                ("CON_DBID", pdb),
                ("CON_ID", "3"),
                ("CON_NAME", "FREEPDB1"),
                ("DB_UNIQUE_NAME", "FREE"),
                ("INSTANCE_NAME", instance),
                ("INSTANCE_NUMBER", "1"),
            ]
            .into_iter()
            .map(|(key, value)| {
                (
                    key.to_owned(),
                    oraclemcp_db::OracleCell::new("VARCHAR2", Some(value.to_owned())),
                )
            })
            .collect(),
        };
        let original =
            oraclemcp_db::catalog_facts::execution_identity(&[physical("2", "free")]).unwrap();
        for changed in [physical("3", "free"), physical("2", "peer")] {
            let audit = AuditFile::new();
            let calls = Arc::new(Calls::default());
            let d = dispatcher(Box::new(Recording(calls.clone())), &audit);
            *calls.identity.lock().unwrap() = Some(changed);
            let state = d.state.lock(&cx).await.unwrap();
            let binding = grant_binding_for_context(&state, DispatchContext::default());
            let (id, signed) = reference(
                &state,
                scoped(
                    binding.clone(),
                    fake_target(),
                    ClosureFingerprints::from_fingerprints([original]),
                    LastDdlTime::new("2026-01-01T00:00:00").unwrap(),
                    false,
                    tenant_predicate(),
                ),
            );
            drop(state);
            let error = call(&cx, &d, json!({"sql":"UPDATE APP.ORDERS SET STATUS=:1 WHERE TENANT_ID=7", "binds":["new"], "scoped_grant":signed})).await.unwrap_err();
            assert_eq!(
                error.error_class,
                ErrorClass::RepreviewRequired,
                "{error:?}"
            );
            assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
            assert_eq!(calls.events.lock().unwrap().as_slice(), &["identity"]);
            assert!(matches!(
                d.state
                    .lock(&cx)
                    .await
                    .unwrap()
                    .scoped_grants
                    .get(&id, &binding),
                Err(oraclemcp_guard::ScopedGrantLookupError::Suspended {
                    reason: SuspendReason::ClosureDrift
                })
            ));
        }
    })
}

#[test]
fn grant_exec_nonempty_workspace_and_hold_refused_before_any_database_io() {
    run(async {
        let cx = Cx::current().unwrap();
        for held in [false, true] {
            let audit = AuditFile::new();
            let calls = Arc::new(Calls::default());
            let d = dispatcher(Box::new(Recording(calls.clone())), &audit);
            let mut args = json!({"sql":"UPDATE APP.ORDERS SET STATUS = :1 WHERE TENANT_ID=7","binds":["caller-value-not-for-audit"],"hold":!held});
            {
                let state = d.state.lock(&cx).await.unwrap();
                if held {
                    state.checkpoints.commit_open("BEFORE");
                    state.checkpoints.note_held_statement();
                }
                let binding = grant_binding_for_context(&state, DispatchContext::default());
                args["scoped_grant"] = reference(
                    &state,
                    scoped(
                        binding,
                        fake_target(),
                        ClosureFingerprints::new(),
                        LastDdlTime::new("2026-01-01T00:00:00").unwrap(),
                        false,
                        tenant_predicate(),
                    ),
                )
                .1
                .into();
            }
            let err = call(&cx, &d, args).await.unwrap_err();
            assert!(err.message.contains("GRANT_WORKSPACE_NOT_EMPTY"), "{err:?}");
            assert_eq!(err.statement_outcome, Some(StatementOutcome::NotStarted));
            assert!(calls.events.lock().unwrap().is_empty());
            let usages = audit.usages();
            assert_eq!(usages.len(), 1);
            assert_eq!(usages[0].rows_affected, Some(0));
            assert!(
                !std::fs::read_to_string(&audit.log)
                    .unwrap()
                    .contains("caller-value-not-for-audit")
            );
        }
    })
}

#[test]
fn grant_exec_backstop_clear_failure_quarantines_and_releases_unstarted_reservation() {
    run(async {
        let cx = Cx::current().unwrap();
        let audit = AuditFile::new();
        let calls = Arc::new(Calls::default());
        let d = dispatcher(Box::new(Recording(calls.clone())), &audit);
        let mut state = d.state.lock(&cx).await.unwrap();
        let binding = grant_binding_for_context(&state, DispatchContext::default());
        let grant = scoped(
            binding.clone(),
            fake_target(),
            ClosureFingerprints::new(),
            LastDdlTime::new("2026-01-01T00:00:00").unwrap(),
            false,
            tenant_predicate(),
        );
        let id = state.scoped_grants.issue(grant).unwrap();
        let DispatcherState {
            conn,
            read_only_backstop,
            scoped_grants,
            level,
            ..
        } = &mut *state;
        read_only_backstop
            .ensure_armed(&cx, conn.as_ref(), level)
            .await
            .unwrap();
        calls.events.lock().unwrap().clear();
        calls
            .fail_clear
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let subject = process_audit_subject();
        let mut attempt = Attempt {
            store: scoped_grants.clone(),
            id: id.clone(),
            binding: binding.clone(),
            auditor: &audit.auditor,
            subject: &subject,
            tool: "oracle_execute",
            usage: AuditGrantUse {
                scope_digest: digest_text(&[1; 32]),
                statement_digest: digest_text(&[2; 32]),
                pre_count: Some(5),
                reserved_rows: Some(5),
                rows_affected: Some(0),
                outcome: StatementOutcome::NotStarted,
                breach: false,
            },
            impact: None,
            terminal: false,
        };
        let args: ExecuteArgs =
            serde_json::from_value(json!({"sql":"UPDATE APP.ORDERS SET STATUS='ok' WHERE ID=1"}))
                .unwrap();
        let mut candidate = Candidate {
            dispatcher: &d,
            conn: conn.as_ref(),
            backstop: read_only_backstop,
            session: level,
            policy: None,
            floor: OperatingLevel::ReadOnly,
            generation: None,
            commit_allowed: false,
            budget: RequestBudget::from_profile(cx.now(), None),
            sql: args.sql.clone(),
            binds: vec![],
        };
        let e = candidate
            .execute(
                &cx,
                &args,
                scoped_grants.reserve(&id, &binding, 5).unwrap(),
                &mut attempt,
            )
            .await
            .unwrap_err();
        assert_eq!(e.statement_outcome, Some(StatementOutcome::NotStarted));
        assert_eq!(*calls.events.lock().unwrap(), ["ROLLBACK"]);
        assert!(d.connection_quarantine().unwrap().is_some());
        assert_eq!(scoped_grants.reserve(&id, &binding, 5).unwrap().rows(), 5);
    })
}

#[test]
fn grant_exec_number_binds_preserve_decimal_precision_and_oracle_exponents() {
    assert_eq!(number_bind("0").unwrap(), json!(0));
    assert_eq!(
        number_bind("-0.00125").unwrap(),
        format!("-1.{:0<37}E-03", "25")
    );
    let tail = "2345678901234567890123456789012345678";
    assert_eq!(
        number_bind(&format!("1{tail}")).unwrap(),
        format!("+1.{tail}E+37")
    );
    assert!(number_bind(&format!("1{tail}9")).is_err());
    for (zeros, expected) in [(129, "-130"), (124, "-125")] {
        assert_eq!(
            number_bind(&format!("0.{}1", "0".repeat(zeros))).unwrap(),
            format!("+1.{:0<37}E{expected}", "")
        );
    }
    assert!(number_bind(&format!("0.{}1", "0".repeat(130))).is_err());
    assert!(number_bind(&format!("1{}", "0".repeat(126))).is_err());
}

struct Live {
    options: OracleConnectOptions,
    owner: String,
}

impl Live {
    async fn connect(&self, cx: &Cx) -> RustOracleConnection {
        RustOracleConnection::connect(cx, self.options.clone())
            .await
            .expect("run-owned FREE23 session")
    }
    fn sql(&self) -> String {
        format!(
            "UPDATE {}.ORDERS SET STATUS = :s WHERE ID >= :first_id",
            self.owner
        )
    }
    fn args(&self, reference: &str, commit: bool) -> Value {
        json!({"sql":self.sql(),"binds":["changed-private-canary",1],"scoped_grant":reference,"commit":commit})
    }
    async fn count(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        sql: &str,
        binds: &[OracleBind],
    ) -> u64 {
        let rows = conn.query_rows(cx, sql, binds).await.unwrap();
        assert_eq!(rows.len(), 1);
        rows[0].text("N").unwrap().parse().unwrap()
    }
    async fn executions(&self, cx: &Cx, observer: &dyn OracleConnection) -> u64 {
        let physical = format!(
            "UPDATE (SELECT * FROM \"{}\".\"ORDERS\" WHERE %",
            self.owner
        );
        self.count(cx,observer,"SELECT NVL(SUM(executions),0) AS n FROM SYS.V_$SQL WHERE parsing_schema_name=:1 AND sql_text LIKE :2",&[self.owner.clone().into(),physical.into()]).await
    }
    async fn changed(&self, cx: &Cx, observer: &dyn OracleConnection) -> u64 {
        self.count(
            cx,
            observer,
            "SELECT COUNT(*) AS n FROM ORDERS WHERE STATUS=:1",
            &["changed-private-canary".into()],
        )
        .await
    }
    async fn issue(&self, cx: &Cx, d: &OracleDispatcher, commit_allowed: bool) -> (String, String) {
        self.issue_with_predicate(cx, d, commit_allowed, tenant_predicate())
            .await
    }

    async fn issue_with_predicate(
        &self,
        cx: &Cx,
        d: &OracleDispatcher,
        commit_allowed: bool,
        predicate: GrantPredicateV1,
    ) -> (String, String) {
        let s = d.state.lock(cx).await.unwrap();
        let target =
            impact::resolve_dml_relations(cx, s.conn.as_ref(), &s.catalog_cache, &self.sql())
                .await
                .unwrap()
                .pop()
                .unwrap();
        let identity = identity(
            cx,
            s.conn.as_ref(),
            &target,
            s.catalog_cache.catalog_change_generation(),
        )
        .await
        .unwrap();
        let verbs = GrantVerbs::parse(&["UPDATE"]).unwrap();
        let columns = BTreeSet::from([ColumnIdent::new("STATUS").unwrap()]);
        let (facts, closures) = collect_target(cx, s.conn.as_ref(), &target, &verbs, &columns)
            .await
            .unwrap();
        let admission = admit_grant_target(&facts, &closures, &verbs, &columns).unwrap();
        let binding = grant_binding_for_context(&s, DispatchContext::default());
        reference(
            &s,
            scoped(
                binding,
                identity,
                admission.closure,
                admission.last_ddl_time,
                commit_allowed,
                predicate,
            ),
        )
    }
    async fn finish(&self, cx: &Cx, d: &OracleDispatcher) {
        d.state
            .lock(cx)
            .await
            .unwrap()
            .conn
            .close(cx)
            .await
            .unwrap();
    }
}

#[derive(Clone, Copy)]
enum DictionaryAccess {
    Any,
    MutationClosure,
    None,
}

fn live_case(rows: u32, case: impl FnOnce(&Live) + std::panic::UnwindSafe + Send) {
    live_case_with_dictionary(rows, DictionaryAccess::Any, case);
}

fn live_case_with_dictionary(
    rows: u32,
    dictionary: DictionaryAccess,
    case: impl FnOnce(&Live) + std::panic::UnwindSafe + Send,
) {
    // Use a fresh account and table for each Oracle case. Never bind a schema
    // supplied by the test environment into the teardown DDL.
    let admin_options = OracleConnectOptions {
        connect_string: std::env::var("ORACLEMCP_TEST_DSN").expect("1523 test DSN"),
        username: Some(std::env::var("ORACLEMCP_TEST_USER").expect("lab admin user")),
        password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").expect("lab admin password")),
        call_timeout: Some(Duration::from_secs(30)),
        ..Default::default()
    };
    assert!(
        admin_options.connect_string.starts_with("localhost:1523/"),
        "requires local FREE23 on 1523"
    );
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).unwrap();
    let owner = format!(
        "OMCP_FX_GU_{:016X}",
        u64::from_be_bytes(nonce[..8].try_into().unwrap())
    );
    let password = format!(
        "G{:016X}a",
        u64::from_be_bytes(nonce[8..].try_into().unwrap())
    );
    let live = Live {
        owner: owner.clone(),
        options: OracleConnectOptions {
            username: Some(owner.clone()),
            password: Some(password.clone()),
            ..admin_options.clone()
        },
    };
    run(async {
        let cx = Cx::current().unwrap();
        let admin = RustOracleConnection::connect(&cx, admin_options.clone())
            .await
            .expect("admin connected");
        admin.execute(&cx,&format!("CREATE USER {owner} IDENTIFIED BY \"{password}\" DEFAULT TABLESPACE USERS QUOTA 128M ON USERS"),&[]).await.expect("create run-owned account");
        admin.close(&cx).await.unwrap();
    });
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run(async {
            let cx = Cx::current().unwrap();
            let admin = RustOracleConnection::connect(&cx, admin_options.clone())
                .await
                .unwrap();
            admin
                .execute(
                    &cx,
                    &format!("GRANT CREATE SESSION, CREATE TABLE, CREATE TRIGGER TO {owner}"),
                    &[],
                )
                .await
                .unwrap();
            match dictionary {
                DictionaryAccess::Any => {
                    admin
                        .execute(&cx, &format!("GRANT SELECT ANY DICTIONARY TO {owner}"), &[])
                        .await
                        .unwrap();
                }
                DictionaryAccess::MutationClosure => {
                    // Only SYS can grant these SYS-owned views on FREE23. Use the same
                    // python-oracledb SYSDBA fixture connection as the W4 lab.
                    let status = std::process::Command::new("python3")
                        .args([
                            "-c",
                            r#"
import os, re, sys, oracledb
owner = sys.argv[1]
assert re.fullmatch(r"OMCP_FX_GU_[0-9A-F]{16}", owner)
with oracledb.connect(user="sys", password=os.environ["ORACLEMCP_TEST_PASSWORD"],
                      dsn=os.environ["ORACLEMCP_TEST_DSN"], mode=oracledb.AUTH_MODE_SYSDBA) as db:
    with db.cursor() as cursor:
        for view in ("DBA_CONSTRAINTS", "DBA_CONS_COLUMNS", "ALL_AUDIT_POLICIES", "REDACTION_POLICIES", "V_$DATABASE"):
            cursor.execute(f"GRANT SELECT ON SYS.{view} TO {owner}")
"#,
                            &owner,
                        ])
                        .status()
                        .expect("start the W4 SYSDBA grant fixture");
                    assert!(
                        status.success(),
                        "grant the five SYS-owned mutation and SCN views"
                    );
                }
                DictionaryAccess::None => {}
            }
            let conn = live.connect(&cx).await;
            conn.execute(&cx,"CREATE TABLE ORDERS (ID NUMBER NOT NULL, TENANT_ID NUMBER NOT NULL, STATUS VARCHAR2(50), PRICE NUMBER, BOOKED DATE, STAMP TIMESTAMP(9))",&[]).await.unwrap();
            if rows != 0 {
                conn.execute(&cx,"INSERT INTO ORDERS (ID,TENANT_ID,STATUS) SELECT LEVEL, 7, 'initial' FROM DUAL CONNECT BY LEVEL <= :1",&[i64::from(rows).into()]).await.unwrap();
                conn.commit(&cx).await.unwrap();
            }
            // A second Free23 session's READ ONLY transaction can see
            // ORA-01466 in the table creation timestamp window. Establish the
            // post-DDL fixture boundary once, before invoking the dispatcher.
            conn.execute(
                &cx,
                "DECLARE remaining NUMBER; BEGIN \
                SELECT 2 - (SYSDATE - last_ddl_time) * 86400 INTO remaining \
                FROM user_objects WHERE object_name = 'ORDERS' AND object_type = 'TABLE'; \
                IF remaining > 0 THEN SYS.DBMS_SESSION.SLEEP(remaining); END IF; END;",
                &[],
            )
            .await
            .unwrap();
            conn.close(&cx).await.unwrap();
            admin.close(&cx).await.unwrap();
        });
        // Debug builds of the full confirm/apply future exceed libtest's default
        // stack before the fixture can unwind and drop its run-owned schema.
        std::thread::scope(|scope| {
            let worker = std::thread::Builder::new()
                .stack_size(64 * 1024 * 1024)
                .spawn_scoped(scope, || case(&live))
                .expect("start native dispatcher case");
            if let Err(panic) = worker.join() {
                std::panic::resume_unwind(panic);
            }
        });
    }));
    run(async {
        let cx = Cx::current().unwrap();
        let admin = RustOracleConnection::connect(&cx, admin_options)
            .await
            .unwrap();
        admin
            .execute(&cx, &format!("DROP USER {owner} CASCADE"), &[])
            .await
            .expect("remove run-owned account");
        admin.close(&cx).await.unwrap();
    });
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

#[test]
#[ignore = "uses the serialized 1523 Free23 lab"]
fn grant_exec_live_million_rows_precount_refused_zero_touched() {
    live_case(1_000_000, |live| {
        run(async {
            let cx = Cx::current().unwrap();
            let audit = AuditFile::new();
            let d = dispatcher(Box::new(live.connect(&cx).await), &audit);
            let observer = live.connect(&cx).await;
            let (_, reference) = live.issue(&cx, &d, true).await;
            let result = call(&cx, &d, live.args(&reference, true))
                .await
                .unwrap_err();
            assert!(result.message.contains("GRANT_ROW_LIMIT"), "{result:?}");
            assert_eq!(result.statement_outcome, Some(StatementOutcome::NotStarted));
            assert_eq!(live.executions(&cx, &observer).await, 0);
            assert_eq!(live.changed(&cx, &observer).await, 0);
            let usages = audit.usages();
            let record = usages.last().unwrap();
            assert_eq!(
                (record.pre_count, record.reserved_rows, record.rows_affected),
                (Some(1_000_000), None, Some(0))
            );
            assert!(!record.breach);
            live.finish(&cx, &d).await;
            observer.close(&cx).await.unwrap();
        })
    })
}

#[test]
#[ignore = "uses the serialized 1523 Free23 lab"]
fn ordinary_account_live_execution_identity_without_mutation_visibility() {
    live_case_with_dictionary(1, DictionaryAccess::None, |live| {
        run(async {
            let cx = Cx::current().unwrap();
            let audit = AuditFile::new();
            let dispatcher = dispatcher(Box::new(live.connect(&cx).await), &audit);
            let observer = live.connect(&cx).await;
            let rows = observer
                .query_rows(&cx, CatalogQueryId::ExecutionIdentity.spec().sql, &[])
                .await
                .unwrap();
            assert_eq!(rows.len(), 1);
            let expected =
                oraclemcp_db::catalog_facts::execution_identity(&rows).expect("physical identity");
            assert_eq!(
                read_execution_identity(&cx, &observer).await.unwrap(),
                expected
            );
            let elevate = |args| dispatch_tool(&cx, &dispatcher, "oracle_set_session_level", args);
            let preview = elevate(json!({"level":"READ_WRITE"})).await.unwrap();
            elevate(json!({"level":"READ_WRITE","execute":true,"confirm":preview["confirmation"]["confirm"]})).await.unwrap();
            let error = dispatch_tool(&cx, &dispatcher, "oracle_preview_sql", json!({
                "sql":format!("UPDATE {}.ORDERS SET STATUS = 'changed-private-canary' WHERE ID = 1", live.owner),
                "commit":true
            })).await.unwrap_err();
            assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
            assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
            let detail = error.impact_decisive.unwrap();
            assert_eq!(
                (detail.field.as_str(), detail.reason.as_str()),
                ("mutation_effect_closure", "catalog_unavailable")
            );
            assert_eq!(live.changed(&cx, &observer).await, 0);
            live.finish(&cx, &dispatcher).await;
            observer.close(&cx).await.unwrap();
        })
    })
}

#[test]
#[ignore = "uses the serialized 1523 Free23 lab"]
fn confirmed_dml_live_unchanged_execution_identity() {
    live_case_with_dictionary(1, DictionaryAccess::MutationClosure, |live| {
        run(async {
            let cx = Cx::current().unwrap();
            let audit = AuditFile::new();
            let d = dispatcher(Box::new(live.connect(&cx).await), &audit);
            let observer = live.connect(&cx).await;
            let denied = observer
                .query_rows(&cx, CatalogQueryId::PdbIdentity.spec().sql, &[])
                .await
                .expect_err("ordinary account must lack the dictionary identity grant");
            assert!(matches!(denied.into_envelope().ora_code, Some(942 | 1031)));
            let elevate = |args| dispatch_tool(&cx, &d, "oracle_set_session_level", args);
            let level = elevate(json!({"level":"READ_WRITE"})).await.unwrap();
            elevate(json!({"level":"READ_WRITE", "execute":true, "confirm":level["confirmation"]["confirm"]})).await.unwrap();
            let sql = format!(
                "UPDATE {}.ORDERS SET STATUS = 'changed-private-canary' WHERE ID = 1",
                live.owner
            );
            let preview = dispatch_tool(
                &cx,
                &d,
                "oracle_preview_sql",
                json!({"sql":sql, "commit":true}),
            )
            .await
            .unwrap();
            let confirm = preview
                .pointer("/execute_confirmation/confirm")
                .and_then(Value::as_str)
                .expect("physical identity proven");
            let applied = call(
                &cx,
                &d,
                json!({"sql":sql, "commit":true, "confirm":confirm}),
            )
            .await
            .unwrap();
            assert_eq!(applied["committed"], true);
            assert_eq!(applied["rows_affected"], 1);
            assert_eq!(live.changed(&cx, &observer).await, 1);
            live.finish(&cx, &d).await;
            observer.close(&cx).await.unwrap();
        })
    })
}

#[test]
#[ignore = "uses the serialized 1523 Free23 lab"]
fn grant_exec_live_rollback_commit_and_zero_boundaries() {
    live_case(2, |live| {
        run(async {
            let cx = Cx::current().unwrap();
            let audit = AuditFile::new();
            let d = dispatcher(Box::new(live.connect(&cx).await), &audit);
            let observer = live.connect(&cx).await;
            observer
                .execute(
                    &cx,
                    "INSERT INTO ORDERS (ID,TENANT_ID,STATUS) VALUES (3,8,'initial')",
                    &[],
                )
                .await
                .unwrap();
            observer.commit(&cx).await.unwrap();
            for (allowed, requested, committed) in [
                (false, false, false),
                (true, false, false),
                (false, true, false),
                (true, true, true),
            ] {
                let (_, reference) = live.issue(&cx, &d, allowed).await;
                let response = call(&cx, &d, live.args(&reference, requested))
                    .await
                    .expect("scoped update");
                assert_eq!(response["rows_affected"], 2);
                assert_eq!(response["committed"], committed);
                assert_eq!(
                    live.changed(&cx, &observer).await,
                    if committed { 2 } else { 0 }
                );
                let record = audit.usages().pop().unwrap();
                assert_eq!(
                    (record.pre_count, record.reserved_rows, record.rows_affected),
                    (Some(2), Some(2), Some(2))
                );
                assert_eq!(
                    record.outcome,
                    if committed {
                        StatementOutcome::Committed
                    } else {
                        StatementOutcome::RolledBack
                    }
                );
                assert!(
                    d.state
                        .lock(&cx)
                        .await
                        .unwrap()
                        .read_only_backstop
                        .is_armed()
                );
            }
            let (_, reference) = live.issue(&cx, &d, true).await;
            let mut args = live.args(&reference, true);
            args["binds"][1] = 999.into();
            let result = call(&cx, &d, args).await.unwrap();
            assert_eq!(result["rows_affected"], 0);
            let record = audit.usages().pop().unwrap();
            assert_eq!(
                (record.pre_count, record.reserved_rows, record.rows_affected),
                (Some(0), Some(0), Some(0))
            );
            observer.execute(
                &cx, "INSERT INTO ORDERS (ID,TENANT_ID,STATUS) SELECT LEVEL + 3, 7, 'initial' FROM DUAL CONNECT BY LEVEL <= 4", &[]
            ).await.unwrap();
            observer.commit(&cx).await.unwrap();
            let before = live.executions(&cx, &observer).await;
            let error = call(&cx, &d, live.args(&reference, true))
                .await
                .unwrap_err();
            assert!(error.message.contains("GRANT_ROW_LIMIT"), "{error:?}");
            assert_eq!(live.executions(&cx, &observer).await, before);
            let record = audit.usages().pop().unwrap();
            assert_eq!(
                (record.pre_count, record.reserved_rows, record.rows_affected),
                (Some(6), None, Some(0))
            );
            observer.execute(&cx,
                "UPDATE ORDERS SET PRICE=12345678901234567890.125, BOOKED=DATE '2026-07-12', STAMP=TIMESTAMP '2026-07-12 03:04:05.123456789' WHERE ID=1",
                &[]).await.unwrap();
            observer.commit(&cx).await.unwrap();
            let terms = [
                (
                    "PRICE",
                    GrantValue::number("12345678901234567890.125").unwrap(),
                ),
                ("BOOKED", GrantValue::date("2026-07-12T00:00:00").unwrap()),
                (
                    "STAMP",
                    GrantValue::timestamp("2026-07-12T03:04:05.123456789").unwrap(),
                ),
            ]
            .into_iter()
            .map(|(name, value)| GrantComparison {
                column: ColumnIdent::new(name).unwrap(),
                op: GrantOp::Eq,
                operand: GrantOperand::Single(value),
            })
            .collect();
            let (_, typed) = live
                .issue_with_predicate(&cx, &d, false, GrantPredicateV1::new(terms))
                .await;
            let response = call(&cx, &d, live.args(&typed, false))
                .await
                .expect("typed grant");
            assert_eq!(response["rows_affected"], 1);
            assert_eq!(audit.usages().pop().unwrap().pre_count, Some(1));
            let log = std::fs::read_to_string(&audit.log).unwrap();
            assert!(!log.contains("changed-private-canary"));
            assert!(!log.contains("TENANT_ID"));
            live.finish(&cx, &d).await;
            observer.close(&cx).await.unwrap();
        })
    })
}

async fn after_count(
    live: &Live,
    cx: &Cx,
    d: &OracleDispatcher,
    id: &str,
    reference: &str,
    between: impl Future<Output = ()>,
) -> (Result<Value, ErrorEnvelope>, u64) {
    let context = DispatchContext::default();
    let mut state = d.state.lock(cx).await.unwrap();
    let args: ExecuteArgs = serde_json::from_value(live.args(reference, true)).unwrap();
    let request = ValidatedUse::resolve(&state, context, &args).unwrap();
    assert_eq!(request.id, id);
    let budget = d.dispatch_request_budget(cx, context).unwrap();
    let subject = process_audit_subject();
    let mut attempt = Attempt::new(
        d.auditor.as_deref().unwrap(),
        &subject,
        "oracle_execute",
        &request,
        state.scoped_grants.clone(),
    );
    let prepared = prepare(cx, d, &mut state, context, &budget, &subject, request)
        .await
        .expect("full guarded grant COUNT");
    let count = prepared.count;
    between.await;
    let result = apply(cx, d, &mut state, context, budget, prepared, &mut attempt).await;
    attempt
        .finish(result.is_ok(), result.as_ref().err())
        .unwrap();
    (result, count)
}

#[test]
#[ignore = "uses the serialized 1523 Free23 lab"]
fn grant_exec_live_race_insert_breach_rolled_back() {
    live_case(5, |live| {
        run(async {
            let cx = Cx::current().unwrap();
            let audit = AuditFile::new();
            let d = dispatcher(Box::new(live.connect(&cx).await), &audit);
            let observer = live.connect(&cx).await;
            let (id, reference) = live.issue(&cx, &d, true).await;
            let (result, count) = after_count(live, &cx, &d, &id, &reference, async {
                observer
                    .execute(
                        &cx,
                        "INSERT INTO ORDERS (ID,TENANT_ID,STATUS) VALUES (6,7,'late')",
                        &[],
                    )
                    .await
                    .unwrap();
                observer.commit(&cx).await.unwrap();
            })
            .await;
            assert_eq!(count, 5);
            let error = result.unwrap_err();
            assert!(error.message.contains("GRANT_ROW_LIMIT"), "{error:?}");
            assert_eq!(error.statement_outcome, Some(StatementOutcome::RolledBack));
            assert_eq!(live.changed(&cx, &observer).await, 0);
            assert_eq!(live.executions(&cx, &observer).await, 1);
            let records = audit.usages();
            let last = records.last().unwrap();
            assert!(last.breach);
            assert_eq!(
                (last.pre_count, last.reserved_rows, last.rows_affected),
                (Some(5), Some(5), Some(6))
            );
            let blocked = call(&cx, &d, live.args(&reference, true))
                .await
                .unwrap_err();
            assert!(blocked.message.contains("GRANT_SUSPENDED"));
            live.finish(&cx, &d).await;
            observer.close(&cx).await.unwrap();
        })
    })
}

#[test]
#[ignore = "uses the serialized 1523 Free23 lab"]
fn grant_exec_live_drift_suspends_before_execution() {
    live_case(1, |live| {
        run(async {
            let cx = Cx::current().unwrap();
            let audit = AuditFile::new();
            let d = dispatcher(Box::new(live.connect(&cx).await), &audit);
            let observer = live.connect(&cx).await;
            let (id, reference) = live.issue(&cx, &d, true).await;
            let (result, count) = after_count(live, &cx, &d, &id, &reference, async {
                observer
                    .execute(
                        &cx,
                        "CREATE TRIGGER ORDERS_UPDATED BEFORE UPDATE ON ORDERS BEGIN NULL; END;",
                        &[],
                    )
                    .await
                    .unwrap();
            })
            .await;
            assert_eq!(count, 1);
            let refused = result.unwrap_err();
            assert_eq!(refused.error_class, ErrorClass::PolicyDenied, "{refused:?}");
            assert!(
                refused.message.starts_with("GRANT_USER_DML_TRIGGER: "),
                "{refused:?}"
            );
            assert_eq!(live.executions(&cx, &observer).await, 0);
            let error = call(&cx, &d, live.args(&reference, true))
                .await
                .unwrap_err();
            assert!(error.message.contains("GRANT_SUSPENDED"));
            live.finish(&cx, &d).await;
            observer.close(&cx).await.unwrap();
        })
    })
}

#[test]
#[ignore = "uses the serialized 1523 Free23 lab"]
fn grant_exec_live_concurrent_uses_one_reaches_oracle() {
    live_case(5, |live| {
        let store = Arc::new(ScopedGrantStore::new());
        let mut issued = None;
        run(async {
            let cx = Cx::current().unwrap();
            let audit = AuditFile::new();
            let d = dispatcher(Box::new(live.connect(&cx).await), &audit);
            d.state.lock(&cx).await.unwrap().scoped_grants = store.clone();
            issued = Some(live.issue(&cx, &d, true).await);
            live.finish(&cx, &d).await;
        });
        let (id, reference) = issued.unwrap();
        let results = std::thread::scope(|scope| {
            let worker = |ready: std::sync::mpsc::Sender<()>,
                          peer: std::sync::mpsc::Receiver<()>| {
                let mut out = None;
                run(async {
                    let cx = Cx::current().unwrap();
                    let audit = AuditFile::new();
                    let d = dispatcher(Box::new(live.connect(&cx).await), &audit);
                    d.state.lock(&cx).await.unwrap().scoped_grants = store.clone();
                    let (result, count) = after_count(live, &cx, &d, &id, &reference, async {
                        ready.send(()).expect("peer count worker alive");
                        peer.recv_timeout(Duration::from_secs(30))
                            .expect("both independent Oracle pre-counts finished");
                    })
                    .await;
                    assert_eq!(count, 5);
                    out = Some(result);
                    live.finish(&cx, &d).await;
                });
                out.unwrap()
            };
            let (left, from_left) = std::sync::mpsc::channel();
            let (right, from_right) = std::sync::mpsc::channel();
            let second = scope.spawn(move || worker(right, from_left));
            [worker(left, from_right), second.join().unwrap()]
        });
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            1,
            "{results:?}"
        );
        assert!(results.iter().any(|r| {
            r.as_ref()
                .is_err_and(|e| e.message.contains("GRANT_ROW_LIMIT"))
        }));
        run(async {
            let cx = Cx::current().unwrap();
            let observer = live.connect(&cx).await;
            assert_eq!(live.executions(&cx, &observer).await, 1);
            assert_eq!(live.changed(&cx, &observer).await, 5);
            observer.close(&cx).await.unwrap();
        });
    })
}

#[test]
#[ignore = "uses the serialized 1523 Free23 lab"]
fn request_grant_live_lifecycle_and_bound_use() {
    live_case(2, |live| {
        run(async {
            let cx = Cx::current().unwrap();
            let options = live.options.clone();
            let audit = Arc::new(AuditFile::new());
            let factory_audit = audit.clone();
            let lane = oraclemcp_core::LaneRuntime::spawn_with_dispatch_factory(
                "request-grant",
                oraclemcp_core::LaneContext::new(
                    "request-grant",
                    "grant-session",
                    "grant-actor",
                    1,
                ),
                Arc::new(move |cx, _| {
                    let options = options.clone();
                    let audit = factory_audit.clone();
                    Box::pin(async move {
                        let conn = RustOracleConnection::connect(cx, options)
                            .await
                            .map_err(DbError::into_envelope)?;
                        Ok(Arc::new(dispatcher(Box::new(conn), &audit)) as Arc<dyn ToolDispatch>)
                    })
                }),
                Duration::from_secs(90),
                4,
                Some(audit.auditor.clone()),
            );
            async fn lane_call(
                cx: &Cx,
                lane: &oraclemcp_core::LaneRuntime,
                tool: &str,
                args: Value,
            ) -> Result<Value, ErrorEnvelope> {
                match lane
                    .dispatch(cx, DispatchContext::default(), tool, args)
                    .await
                {
                    asupersync::Outcome::Ok(value) => Ok(value),
                    asupersync::Outcome::Err(error) => Err(error),
                    outcome => panic!("unexpected lane outcome {outcome:?}"),
                }
            }
            let invoke = |args| lane_call(&cx, &lane, "oracle_request_grant", args);
            let proposal = json!({"action":"preview","target":{"owner":live.owner,"table":"ORDERS"},
                "verbs":["UPDATE"],"columns":["STATUS"],"predicate":[{"column":"TENANT_ID","op":"eq","value":7}],
                "max_rows_per_statement":2,"max_statements":3,"max_total_rows":5,"ttl_seconds":300});
            let preview = invoke(proposal.clone()).await.expect("grant preview");
            assert_eq!(preview["impact"]["rows"]["value"]["value"], 2);
            let applied = invoke(json!({"action":"apply","confirm":preview["confirm"]}))
                .await
                .unwrap();
            assert_eq!(applied["approval_mode"], "self_confirmation");
            let grant = applied["grant"].as_str().unwrap();
            let result = lane_call(&cx, &lane, "oracle_execute", live.args(grant, false))
                .await
                .unwrap();
            assert_eq!(result["rolled_back"], true);
            assert_eq!(result["rows_affected"], 2);
            let status = invoke(json!({"action":"status"})).await.unwrap();
            assert_eq!(status["grants"][0]["remaining_statements"], 2);
            invoke(json!({"action":"drop","grant":grant}))
                .await
                .unwrap();
            assert!(
                lane_call(&cx, &lane, "oracle_execute", live.args(grant, false))
                    .await
                    .unwrap_err()
                    .message
                    .contains("GRANT_REVOKED")
            );
            let observer = live.connect(&cx).await;
            assert_eq!(live.changed(&cx, &observer).await, 0);
            let fresh = invoke(proposal).await.unwrap();
            observer
                .execute(
                    &cx,
                    "CREATE TRIGGER ORDERS_UPDATED AFTER UPDATE ON ORDERS BEGIN NULL; END;",
                    &[],
                )
                .await
                .unwrap();
            let refused = invoke(json!({"action":"apply","confirm":fresh["confirm"]}))
                .await
                .unwrap_err();
            assert_eq!(refused.error_class, ErrorClass::RepreviewRequired);
            let listed = invoke(json!({"action":"status"})).await.unwrap();
            assert_eq!(listed["grants"].as_array().unwrap().len(), 1);
            assert_eq!(listed["grants"][0]["state"], "revoked");
            observer.close(&cx).await.unwrap();
            ToolDispatch::close(
                &lane,
                &cx,
                oraclemcp_core::DispatchCloseReason::ServerShutdown,
            )
            .await
            .unwrap();
        });
    });
}

/// xgxom: a caller-actionable grant-shape refusal reports the matcher's code
/// first and keeps the GRANT_MISMATCH class; every other plan error stays the
/// generic mismatch.
#[test]
fn grant_use_plan_refusal_reports_the_specific_reason() {
    use oraclemcp_guard::effective_dml_plan::DmlPlanError;
    for (error, code) in [
        (DmlPlanError::InsertRefused, "GRANT_INSERT_REFUSED"),
        (DmlPlanError::MergeRefused, "GRANT_MERGE_REFUSED"),
        (DmlPlanError::ColumnNotGranted, "GRANT_COLUMN_NOT_GRANTED"),
        (
            DmlPlanError::SetPredicateColumn,
            "GRANT_SET_PREDICATE_COLUMN",
        ),
        (DmlPlanError::ReservedBindName, "GRANT_RESERVED_BIND_NAME"),
    ] {
        let envelope = plan_refusal(error);
        assert_eq!(envelope.error_class, ErrorClass::InvalidArguments);
        assert_eq!(
            envelope.statement_outcome,
            Some(StatementOutcome::NotStarted)
        );
        assert_eq!(
            envelope.message,
            format!("{code}: the scoped grant does not cover this statement (GRANT_MISMATCH)")
        );
    }
    for error in [
        DmlPlanError::Parse,
        DmlPlanError::UnsupportedStatement,
        DmlPlanError::GrantMismatch,
        DmlPlanError::InvalidEffectivePlan,
        DmlPlanError::BindCountMismatch,
    ] {
        let envelope = plan_refusal(error);
        assert_eq!(envelope.error_class, ErrorClass::InvalidArguments);
        assert_eq!(
            envelope.message,
            "GRANT_MISMATCH: scoped or session write authorization refused"
        );
    }
}

/// xgxom, through the dispatcher against FREE23: each refused grant use names
/// its specific reason, and none of the candidate statements reaches Oracle.
#[test]
#[ignore = "uses the serialized 1523 Free23 lab"]
fn grant_exec_live_refusal_names_the_specific_reason() {
    live_case(3, |live| {
        run(async {
            let cx = Cx::current().unwrap();
            let audit = AuditFile::new();
            let d = dispatcher(Box::new(live.connect(&cx).await), &audit);
            let observer = live.connect(&cx).await;
            let (_, reference) = live.issue(&cx, &d, true).await;
            let owner = &live.owner;
            let cases = [
                (
                    format!(
                        "INSERT INTO {owner}.ORDERS (ID, TENANT_ID, STATUS) VALUES (99, 7, 'x') /* XGXOM_INS */"
                    ),
                    json!([]),
                    "GRANT_INSERT_REFUSED",
                    "XGXOM_INS",
                ),
                (
                    format!(
                        "MERGE INTO {owner}.ORDERS D USING (SELECT 1 AS ID FROM DUAL) S ON (D.ID = S.ID) WHEN MATCHED THEN UPDATE SET D.STATUS = 'x' /* XGXOM_MRG */"
                    ),
                    json!([]),
                    "GRANT_MERGE_REFUSED",
                    "XGXOM_MRG",
                ),
                (
                    format!("UPDATE {owner}.ORDERS SET PRICE = 1 WHERE ID = 1 /* XGXOM_COL */"),
                    json!([]),
                    "GRANT_COLUMN_NOT_GRANTED",
                    "XGXOM_COL",
                ),
                (
                    format!("UPDATE {owner}.ORDERS SET TENANT_ID = 8 WHERE ID = 1 /* XGXOM_SPC */"),
                    json!([]),
                    "GRANT_SET_PREDICATE_COLUMN",
                    "XGXOM_SPC",
                ),
                (
                    format!(
                        "UPDATE {owner}.ORDERS SET STATUS = 'x' WHERE TENANT_ID = :OMCP_G0 /* XGXOM_BND */"
                    ),
                    json!([8]),
                    "GRANT_RESERVED_BIND_NAME",
                    "XGXOM_BND",
                ),
            ];
            for (sql, binds, code, tag) in cases {
                let error = call(
                    &cx,
                    &d,
                    json!({"sql": sql, "binds": binds, "scoped_grant": reference, "commit": true}),
                )
                .await
                .unwrap_err();
                assert_eq!(error.error_class, ErrorClass::InvalidArguments, "{error:?}");
                assert!(error.message.starts_with(&format!("{code}: ")), "{error:?}");
                assert!(error.message.contains("GRANT_MISMATCH"), "{error:?}");
                assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
                let parsed = live
                    .count(
                        &cx,
                        &observer,
                        "SELECT COUNT(*) AS n FROM SYS.V_$SQL WHERE INSTR(sql_text, :1 || :2) > 0",
                        &[tag[..6].to_owned().into(), tag[6..].to_owned().into()],
                    )
                    .await;
                assert_eq!(parsed, 0, "{tag} reached Oracle");
            }
            assert_eq!(live.executions(&cx, &observer).await, 0);
            assert_eq!(
                live.count(
                    &cx,
                    &observer,
                    "SELECT COUNT(*) AS n FROM ORDERS WHERE TENANT_ID = 7 AND STATUS = 'initial' AND PRICE IS NULL",
                    &[],
                )
                .await,
                3
            );
            assert_eq!(
                live.count(&cx, &observer, "SELECT COUNT(*) AS n FROM ORDERS", &[])
                    .await,
                3
            );
            let usages = audit.usages();
            assert!(
                usages
                    .iter()
                    .all(|usage| usage.rows_affected.unwrap_or(0) == 0)
            );
            observer.close(&cx).await.unwrap();
            live.finish(&cx, &d).await;
        });
    });
}

/// wypfp: a malformed `sgr1.` reference, a non-grant token passed as
/// `scoped_grant`, and a grant reference passed as `confirm` are each refused
/// before any database I/O and leave exactly one BLOCKED audit record that
/// carries the statement digest and the typed class but no token material.
#[test]
fn refused_grant_token_kinds_are_audited_without_token_material() {
    run(async {
        let cx = Cx::current().unwrap();
        let sql = "UPDATE APP.ORDERS SET STATUS = 'SHIPPED' WHERE TENANT_ID = 7";
        for (case, field, kind, code) in [
            ("malformed", "scoped_grant", "malformed", "GRANT_MISMATCH"),
            (
                "confirm_as_grant",
                "scoped_grant",
                "confirm",
                "GRANT_TOKEN_KIND_MISMATCH",
            ),
            (
                "grant_as_confirm",
                "confirm",
                "grant",
                "GRANT_TOKEN_KIND_MISMATCH",
            ),
        ] {
            let audit = AuditFile::new();
            let calls = Arc::new(Calls::default());
            let d = dispatcher(Box::new(Recording(calls.clone())), &audit);
            let token = {
                let state = d.state.lock(&cx).await.unwrap();
                let binding = grant_binding_for_context(&state, DispatchContext::default());
                let grant = reference(
                    &state,
                    scoped(
                        binding,
                        fake_target(),
                        ClosureFingerprints::new(),
                        LastDdlTime::new("2026-01-01T00:00:00").unwrap(),
                        false,
                        tenant_predicate(),
                    ),
                )
                .1;
                match kind {
                    "malformed" => "sgr1.wypfp-not-a-grant-reference".to_owned(),
                    "confirm" => "exg1.wypfp-preview-confirm-token-material".to_owned(),
                    _ => grant,
                }
            };
            let mut args = json!({ "sql": sql });
            args[field] = token.clone().into();
            let err = call(&cx, &d, args).await.unwrap_err();
            assert_eq!(
                err.error_class,
                ErrorClass::InvalidArguments,
                "{case}: {err:?}"
            );
            assert_eq!(
                err.message,
                format!("{code}: scoped or session write authorization refused"),
                "{case}"
            );
            assert_eq!(
                err.statement_outcome,
                Some(StatementOutcome::NotStarted),
                "{case}"
            );
            assert!(
                calls.events.lock().unwrap().is_empty(),
                "{case}: no database I/O"
            );

            let log = std::fs::read_to_string(&audit.log).unwrap();
            let records: Vec<oraclemcp_audit::AuditRecord> = log
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect();
            assert_eq!(records.len(), 1, "{case}: exactly one audit record: {log}");
            let record = &records[0];
            assert!(record.hash_is_valid(), "{case}");
            assert_eq!(record.tool, "oracle_execute", "{case}");
            assert_eq!(record.danger_level, "REFUSED", "{case}");
            assert_eq!(record.decision, AuditDecision::Blocked, "{case}");
            assert_eq!(record.outcome, AuditOutcome::Failed, "{case}");
            assert!(record.db_evidence.is_none(), "{case}");
            let json = serde_json::to_value(record).unwrap();
            assert_eq!(
                json["failure"],
                json!({ "error_class": "INVALID_ARGUMENTS" }),
                "{case}"
            );
            assert_eq!(
                record.sql_sha256,
                oraclemcp_audit::sha256_hex(sql.as_bytes()),
                "{case}: the record binds the refused statement"
            );
            for part in
                std::iter::once(token.as_str()).chain(token.split('.').filter(|p| p.len() > 4))
            {
                assert!(
                    !log.contains(part),
                    "{case}: token material {part:?} reached the audit log"
                );
            }
        }
    })
}

/// Assert the signed log holds exactly one BLOCKED refusal record for `tool`
/// binding `statement` with the typed INVALID_ARGUMENTS class, and that no
/// part of `token` reached it.
fn assert_single_blocked_grant_refusal(
    case: &str,
    audit: &AuditFile,
    tool: &str,
    statement: &str,
    token: &str,
) {
    let log = std::fs::read_to_string(&audit.log).unwrap();
    let records: Vec<oraclemcp_audit::AuditRecord> = log
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(records.len(), 1, "{case}: exactly one audit record: {log}");
    let record = &records[0];
    assert!(record.hash_is_valid(), "{case}");
    assert_eq!(record.tool, tool, "{case}");
    assert_eq!(record.danger_level, "REFUSED", "{case}");
    assert_eq!(record.decision, AuditDecision::Blocked, "{case}");
    assert_eq!(record.outcome, AuditOutcome::Failed, "{case}");
    assert!(record.db_evidence.is_none(), "{case}");
    assert_eq!(
        serde_json::to_value(record).unwrap()["failure"],
        json!({ "error_class": "INVALID_ARGUMENTS" }),
        "{case}"
    );
    assert_eq!(
        record.sql_sha256,
        oraclemcp_audit::sha256_hex(statement.as_bytes()),
        "{case}: the record binds the refused statement"
    );
    for part in std::iter::once(token).chain(token.split('.').filter(|p| p.len() > 4)) {
        assert!(
            !log.contains(part),
            "{case}: token material {part:?} reached the audit log"
        );
    }
}

/// cwpir: the grant-token misuse wypfp audited on oracle_execute is refused
/// the same way on execute_approved, deploy_ddl, oracle_create_or_replace,
/// custom inline-SQL write tools and oracle_preview_dml. Each refusal keeps
/// its class, message and not_started outcome, performs no database I/O and
/// leaves exactly one BLOCKED record (through the full dispatch path, so the
/// post-dispatch observer cannot add a second one) without token material.
#[test]
fn refused_grant_token_misuse_on_other_write_tools_is_audited_once() {
    run(async {
        let cx = Cx::current().unwrap();
        let sql = "UPDATE APP.ORDERS SET STATUS = 'SHIPPED' WHERE TENANT_ID = 7";
        let ddl = "CREATE TABLE APP.CWPIR_T (ID NUMBER)";
        let source = "CREATE OR REPLACE PROCEDURE APP.CWPIR_P AS BEGIN NULL; END;";
        let custom_sql = "UPDATE app.orders SET status = 'SHIPPED' WHERE id = :id";
        let replay_descriptor =
            json!(["oraclemcp:statement-input:v1", "execute_approved", {}]).to_string();
        let malformed = "sgr1.cwpir-not-a-grant-reference";
        let confirm = "exg1.cwpir-preview-confirm-token-material";
        // (case, tool, args with GRANT standing for a real grant reference,
        //  statement the record binds, refusal code)
        let cases: Vec<(&str, &str, Value, &str, &str)> = vec![
            (
                "approved_grant_as_token_with_sql",
                "execute_approved",
                json!({ "sql": sql, "token": "GRANT" }),
                sql,
                "GRANT_TOKEN_KIND_MISMATCH",
            ),
            (
                "approved_grant_as_token_replay",
                "execute_approved",
                json!({ "token": "GRANT" }),
                &replay_descriptor,
                "GRANT_TOKEN_KIND_MISMATCH",
            ),
            (
                "approved_malformed_scoped_grant",
                "execute_approved",
                json!({ "sql": sql, "scoped_grant": malformed }),
                sql,
                "GRANT_MISMATCH",
            ),
            (
                "approved_confirm_as_scoped_grant",
                "execute_approved",
                json!({ "sql": sql, "scoped_grant": confirm }),
                sql,
                "GRANT_TOKEN_KIND_MISMATCH",
            ),
            (
                "deploy_ddl_grant_as_confirm",
                "deploy_ddl",
                json!({ "ddl": ddl, "execute": true, "confirm": "GRANT" }),
                ddl,
                "GRANT_TOKEN_KIND_MISMATCH",
            ),
            (
                "create_or_replace_grant_as_confirm",
                "oracle_create_or_replace",
                json!({ "source_code": source, "execute": true, "confirm": "GRANT" }),
                source,
                "GRANT_TOKEN_KIND_MISMATCH",
            ),
            (
                "custom_write_grant_as_confirm",
                "app_ship_order",
                json!({ "id": 7, "confirm": "GRANT" }),
                custom_sql,
                "GRANT_TOKEN_KIND_MISMATCH",
            ),
            (
                "preview_dml_scoped_grant",
                "oracle_preview_dml",
                json!({ "sql": sql, "scoped_grant": "GRANT" }),
                sql,
                "GRANT_MISMATCH",
            ),
        ];
        let definitions = oraclemcp_core::parse_tools_file(&format!(
            r#"
            [[tool]]
            name = "app_ship_order"
            description = "Synthetic custom write"
            sql = "{custom_sql}"

            [[tool.params]]
            name = "id"
            type = "integer"
            required = true
            description = "Order id"
            "#
        ))
        .unwrap();
        for (case, tool, mut args, statement, code) in cases {
            let audit = AuditFile::new();
            let calls = Arc::new(Calls::default());
            let mut d = dispatcher(Box::new(Recording(calls.clone())), &audit);
            let loaded = oraclemcp_core::load_tools(
                &definitions,
                &DEFAULT_CLASSIFIER,
                OperatingLevel::ReadWrite,
            )
            .unwrap();
            d.state.get_mut().unwrap().custom_catalog =
                ActiveCustomCatalog::new(1, CustomToolCatalog::new(loaded));
            if tool == "oracle_preview_dml" {
                // Below READ_WRITE the dry run answers not_applicable before
                // it looks at the grant; elevate so the grant is examined.
                d.state
                    .get_mut()
                    .unwrap()
                    .level
                    .set_current_level(OperatingLevel::ReadWrite)
                    .unwrap();
            }
            let grant = {
                let state = d.state.lock(&cx).await.unwrap();
                let binding = grant_binding_for_context(&state, DispatchContext::default());
                reference(
                    &state,
                    scoped(
                        binding,
                        fake_target(),
                        ClosureFingerprints::new(),
                        LastDdlTime::new("2026-01-01T00:00:00").unwrap(),
                        false,
                        tenant_predicate(),
                    ),
                )
                .1
            };
            let mut token = String::new();
            for field in ["token", "confirm", "scoped_grant"] {
                if let Some(value) = args.get(field).and_then(Value::as_str) {
                    token = if value == "GRANT" {
                        grant.clone()
                    } else {
                        value.to_owned()
                    };
                    args[field] = token.clone().into();
                }
            }
            let outcome =
                ToolDispatch::dispatch(&d, &cx, DispatchContext::default(), tool, args).await;
            let Outcome::Err(err) = outcome else {
                panic!("{case}: grant-token misuse must be refused: {outcome:?}");
            };
            assert_eq!(
                err.error_class,
                ErrorClass::InvalidArguments,
                "{case}: {err:?}"
            );
            assert_eq!(
                err.message,
                format!("{code}: scoped or session write authorization refused"),
                "{case}"
            );
            assert_eq!(
                err.statement_outcome,
                Some(StatementOutcome::NotStarted),
                "{case}"
            );
            assert!(
                calls.events.lock().unwrap().is_empty(),
                "{case}: no database I/O"
            );
            assert_single_blocked_grant_refusal(case, &audit, tool, statement, &token);
        }
    })
}

/// cwpir review: the execute_approved grant-token hook must not change how a
/// guard refusal of a replayed preview is recorded. A replayed preview above
/// the session level records the guard refusal of the previewed statement,
/// exactly once. A grant reference offered as the token is refused as
/// GRANT_TOKEN_KIND_MISMATCH before the replay is looked up (even when the
/// same string were registered as a preview token), recorded exactly once
/// with the statement-input descriptor and no token material.
#[test]
fn execute_approved_grant_token_keeps_guard_refusal_recording() {
    run(async {
        let cx = Cx::current().unwrap();
        let previewed = "UPDATE APP.ORDERS SET STATUS = 'SHIPPED' WHERE TENANT_ID = 7";
        for token in ["cwpir-preview-token-0001", "sgr1.cwpir-registered-replay"] {
            let audit = AuditFile::new();
            let calls = Arc::new(Calls::default());
            let mut d = dispatcher(Box::new(Recording(calls.clone())), &audit);
            let state = d.state.get_mut().unwrap();
            assert!(
                state.level.effective_level() < OperatingLevel::ReadWrite,
                "the replay must sit above the session level"
            );
            state.execute_approved_tokens.insert(
                token.into(),
                ExecuteApprovedGrant {
                    sql: previewed.into(),
                    required_level: OperatingLevel::ReadWrite,
                    active_profile: state.active_profile.clone(),
                    expires_at: Instant::now() + Duration::from_secs(300),
                },
            );
            let outcome = ToolDispatch::dispatch(
                &d,
                &cx,
                DispatchContext::default(),
                "execute_approved",
                json!({ "token": token }),
            )
            .await;
            let Outcome::Err(err) = outcome else {
                panic!("{token}: the replay must be refused: {outcome:?}");
            };
            assert!(
                calls.events.lock().unwrap().is_empty(),
                "{token}: no database I/O"
            );
            if token.starts_with("sgr1.") {
                assert_eq!(
                    err.message,
                    "GRANT_TOKEN_KIND_MISMATCH: scoped or session write authorization refused"
                );
                assert_single_blocked_grant_refusal(
                    token,
                    &audit,
                    "execute_approved",
                    &json!(["oraclemcp:statement-input:v1", "execute_approved", {}]).to_string(),
                    token,
                );
            } else {
                assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow, "{err:?}");
                let log = std::fs::read_to_string(&audit.log).unwrap();
                let records: Vec<oraclemcp_audit::AuditRecord> = log
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                assert_eq!(records.len(), 1, "exactly one guard refusal: {log}");
                let record = &records[0];
                assert!(record.hash_is_valid());
                assert_eq!(record.tool, "execute_approved");
                assert_eq!(record.decision, AuditDecision::Blocked);
                assert_eq!(
                    serde_json::to_value(record).unwrap()["failure"]["error_class"],
                    json!("OPERATING_LEVEL_TOO_LOW")
                );
                assert_eq!(
                    record.sql_sha256,
                    oraclemcp_audit::sha256_hex(previewed.as_bytes()),
                    "the guard refusal binds the previewed statement"
                );
                assert!(!log.contains(token));
            }
        }
    })
}

fn text_row(columns: &[(&str, &str)]) -> OracleRow {
    OracleRow {
        columns: columns
            .iter()
            .map(|(key, value)| {
                (
                    (*key).to_owned(),
                    oraclemcp_db::OracleCell::new("VARCHAR2", Some((*value).to_owned())),
                )
            })
            .collect(),
    }
}

fn audit_records(audit: &AuditFile) -> (String, Vec<oraclemcp_audit::AuditRecord>) {
    let log = std::fs::read_to_string(&audit.log).unwrap();
    let records = log
        .lines()
        .map(|line| serde_json::from_str::<oraclemcp_audit::AuditRecord>(line).unwrap())
        .collect();
    (log, records)
}

/// z6286: a grant use refused AFTER the grant resolved already has its signed
/// grant-use record (zero rows, BLOCKED), which also carries the refusal's
/// typed cause. The post-dispatch observer must not sign a second
/// POLICY_DENIED record for the same refused attempt. Driven
/// through the full `ToolDispatch::dispatch` (observer included): the
/// post-resolution refusals reachable without Oracle (a non-empty workspace
/// via `hold` or a held checkpoint, a preview token beside the grant) keep
/// exactly the grant-use record. Refusals before the grant resolves (an SQL
/// policy deny or level floor, refused by the dispatch policy gate; a revoked
/// grant at lookup) have no grant-use record and keep exactly the observer's.
#[test]
fn refused_post_resolution_grant_use_is_audited_once() {
    run(async {
        let cx = Cx::current().unwrap();
        let identity_row = text_row(&[
            ("DBID", "1"),
            ("CON_DBID", "2"),
            ("CON_ID", "3"),
            ("CON_NAME", "FREEPDB1"),
            ("DB_UNIQUE_NAME", "FREE"),
            ("INSTANCE_NAME", "free"),
            ("INSTANCE_NUMBER", "1"),
        ]);
        let identity =
            oraclemcp_db::catalog_facts::execution_identity(std::slice::from_ref(&identity_row))
                .unwrap();
        let deny = |effect| SqlPolicyConfig {
            version: 1,
            rules: vec![SqlPolicyRuleConfig {
                id: "z6286-rule".into(),
                match_clause: SqlPolicyMatchConfig {
                    schema: Some("APP".into()),
                    object: Some("ORDERS".into()),
                    verb: Some(SqlPolicyVerb::Update),
                    principal: None,
                },
                effect,
            }],
        };
        let sql = "UPDATE APP.ORDERS SET STATUS = :1 WHERE TENANT_ID = 7";
        struct Case {
            name: &'static str,
            extra: Value,
            held: bool,
            policy: Option<SqlPolicyConfig>,
            revoke: bool,
            /// The refusal happens after the grant resolved, so the signed
            /// grant-use record is the one record. Otherwise the observer's
            /// signed refusal is.
            grant_record: bool,
            class: ErrorClass,
            code: &'static str,
        }
        let cases = [
            Case {
                name: "hold",
                extra: json!({ "hold": true }),
                held: false,
                policy: None,
                revoke: false,
                grant_record: true,
                class: ErrorClass::PolicyDenied,
                code: "GRANT_WORKSPACE_NOT_EMPTY",
            },
            Case {
                name: "held checkpoint",
                extra: json!({}),
                held: true,
                policy: None,
                revoke: false,
                grant_record: true,
                class: ErrorClass::PolicyDenied,
                code: "GRANT_WORKSPACE_NOT_EMPTY",
            },
            Case {
                name: "preview token beside the grant",
                extra: json!({ "confirm": "z6286-preview-token" }),
                held: false,
                policy: None,
                revoke: false,
                grant_record: true,
                class: ErrorClass::InvalidArguments,
                code: "GRANT_TOKEN_KIND_MISMATCH",
            },
            Case {
                name: "sql policy deny (before resolution)",
                extra: json!({}),
                held: false,
                policy: Some(deny(SqlPolicyEffectConfig::Deny)),
                revoke: false,
                grant_record: false,
                class: ErrorClass::PolicyDenied,
                code: "",
            },
            Case {
                name: "sql policy floor (before resolution)",
                extra: json!({}),
                held: false,
                policy: Some(deny(SqlPolicyEffectConfig::RequireLevel {
                    level: OperatingLevel::Admin,
                })),
                revoke: false,
                grant_record: false,
                class: ErrorClass::PolicyDenied,
                code: "",
            },
        ];
        let lookup = Case {
            name: "revoked grant (lookup)",
            extra: json!({}),
            held: false,
            policy: None,
            revoke: true,
            grant_record: false,
            class: ErrorClass::PolicyDenied,
            code: "",
        };
        for case in cases.into_iter().chain([lookup]) {
            let name = case.name;
            let audit = AuditFile::new();
            let calls = Arc::new(Calls::default());
            *calls.identity.lock().unwrap() = Some(identity_row.clone());
            *calls.session_context.lock().unwrap() = Some(text_row(&[("CURRENT_SCHEMA", "APP")]));
            let d =
                dispatcher(Box::new(Recording(calls.clone())), &audit).with_sql_policy(case.policy);
            let mut args = json!({ "sql": sql, "binds": ["z6286-bind-value"] });
            for (key, value) in case.extra.as_object().unwrap() {
                args[key] = value.clone();
            }
            {
                let state = d.state.lock(&cx).await.unwrap();
                if case.held {
                    state.checkpoints.commit_open("BEFORE");
                    state.checkpoints.note_held_statement();
                }
                let binding = grant_binding_for_context(&state, DispatchContext::default());
                let (_id, signed) = reference(
                    &state,
                    scoped(
                        binding,
                        fake_target(),
                        ClosureFingerprints::from_fingerprints([identity]),
                        LastDdlTime::new("2026-01-01T00:00:00").unwrap(),
                        false,
                        tenant_predicate(),
                    ),
                );
                if case.revoke {
                    assert_eq!(state.scoped_grants.revoke_all(), 1, "{name}");
                }
                args["scoped_grant"] = signed.into();
            }
            let outcome =
                ToolDispatch::dispatch(&d, &cx, DispatchContext::default(), "oracle_execute", args)
                    .await;
            let Outcome::Err(err) = outcome else {
                panic!("{name}: the grant use must be refused: {outcome:?}");
            };
            assert_eq!(err.error_class, case.class, "{name}: {err:?}");
            assert!(err.message.starts_with(case.code), "{name}: {err:?}");
            assert_eq!(
                err.statement_outcome,
                Some(StatementOutcome::NotStarted),
                "{name}"
            );
            let events = calls.events.lock().unwrap().clone();
            assert!(
                !events.iter().any(|event| event.starts_with("UPDATE")),
                "{name}: the statement never reaches Oracle: {events:?}"
            );
            let (log, records) = audit_records(&audit);
            assert_eq!(records.len(), 1, "{name}: exactly one record: {log}");
            let record = &records[0];
            assert!(record.hash_is_valid(), "{name}");
            assert_eq!(record.tool, "oracle_execute", "{name}");
            assert_eq!(record.decision, AuditDecision::Blocked, "{name}");
            // Either way the one record carries the refusal's typed cause.
            assert_eq!(
                serde_json::to_value(record).unwrap()["failure"]["error_class"],
                serde_json::to_value(case.class).unwrap(),
                "{name}: {log}"
            );
            if !case.grant_record {
                // No grant-use record exists: the observer's signed refusal
                // is this attempt's one record.
                assert!(record.db_evidence.is_none(), "{name}: {log}");
            } else {
                let usage = record
                    .db_evidence
                    .as_ref()
                    .and_then(|evidence| evidence.grant_use.as_ref())
                    .unwrap_or_else(|| panic!("{name}: the grant-use record remains: {log}"));
                assert_eq!(usage.rows_affected, Some(0), "{name}");
                assert_eq!(usage.outcome, StatementOutcome::NotStarted, "{name}");
            }
            assert!(!log.contains("z6286-bind-value"), "{name}");
        }
    })
}

/// z6286 on Oracle: GRANT_ROW_LIMIT is refused at reservation, after the
/// grant resolved and the precount ran. Through the full
/// `ToolDispatch::dispatch` the refused use has exactly one `oracle_execute`
/// record, the grant-use record, and no second POLICY_DENIED refusal.
#[test]
#[ignore = "uses the serialized 1523 Free23 lab"]
fn grant_exec_live_row_limit_refusal_audited_once() {
    live_case(6, |live| {
        run(async {
            let cx = Cx::current().unwrap();
            let audit = AuditFile::new();
            let d = dispatcher(Box::new(live.connect(&cx).await), &audit);
            let (_, reference) = live.issue(&cx, &d, true).await;
            let before = audit_records(&audit).1.len();
            let outcome = ToolDispatch::dispatch(
                &d,
                &cx,
                DispatchContext::default(),
                "oracle_execute",
                live.args(&reference, true),
            )
            .await;
            let Outcome::Err(err) = outcome else {
                panic!("six rows exceed the five-row grant: {outcome:?}");
            };
            assert_eq!(err.error_class, ErrorClass::PolicyDenied, "{err:?}");
            assert!(err.message.contains("GRANT_ROW_LIMIT"), "{err:?}");
            assert_eq!(err.statement_outcome, Some(StatementOutcome::NotStarted));
            let (log, records) = audit_records(&audit);
            let use_records: Vec<_> = records[before..]
                .iter()
                .filter(|record| record.tool == "oracle_execute")
                .collect();
            assert_eq!(use_records.len(), 1, "exactly one use record: {log}");
            let usage = use_records[0]
                .db_evidence
                .as_ref()
                .and_then(|evidence| evidence.grant_use.as_ref())
                .expect("the grant-use record remains");
            assert_eq!(use_records[0].decision, AuditDecision::Blocked);
            assert_eq!(
                serde_json::to_value(use_records[0]).unwrap()["failure"]["error_class"],
                json!("POLICY_DENIED"),
                "the grant-use record carries the refusal's typed cause: {log}"
            );
            assert_eq!((usage.pre_count, usage.rows_affected), (Some(6), Some(0)));
            live.finish(&cx, &d).await;
        })
    })
}

mod trigger_drift {
    //! ggnf5: a user DML trigger that appears after apply is named at use time,
    //! before the generic closure-unavailable answer; a closure that cannot
    //! show the trigger keeps the generic fail-closed answer.
    use super::*;
    use oraclemcp_guard::mutation_closure::{
        MutationCatalogObservation, MutationCatalogSource, MutationColumns, MutationComputation,
        MutationDatabaseIdentity, MutationEffectClosureV1, MutationMechanism,
        MutationMechanismFact, MutationRelationScope, MutationStatementKind, MutationTarget,
        MutationUnavailableReason,
    };
    use oraclemcp_guard::scoped_grant::admission::{AdmittedGrantTarget, GrantTargetFacts};
    use oraclemcp_guard::{RoutineEffect, RoutineEffectsV1};

    const HASH: &str = "0000000000000000000000000000000000000000000000000000000000000001";

    fn target() -> MutationTarget {
        MutationTarget {
            owner: "APP".into(),
            name: "ORDERS".into(),
            object_id: 88,
            object_edition: None,
            last_ddl_time: "2026-01-01T00:00:00".into(),
        }
    }

    fn facts() -> GrantTargetFacts {
        GrantTargetFacts {
            target: target(),
            execution_identity: [17; 32],
            partitioned: false,
            index_organized: false,
            clustered: false,
            temporary: false,
            external: false,
            remote: false,
        }
    }

    fn root() -> MutationRelationScope {
        MutationRelationScope {
            target: target(),
            statement_kind: MutationStatementKind::Update,
            columns: MutationColumns::Named(BTreeSet::from(["STATUS".into()])),
        }
    }

    fn complete() -> MutationEffectClosureV1 {
        let mut closure = MutationEffectClosureV1::new(
            Some(MutationDatabaseIdentity {
                dbid: "1".into(),
                container: "FREEPDB1".into(),
                edition: "ORA$BASE".into(),
            }),
            root(),
        );
        for source in MutationCatalogSource::ALL {
            closure.observations.push(MutationCatalogObservation {
                scope: root(),
                source,
                computation: MutationComputation::Computed,
                source_sha256: Some(HASH.into()),
                row_count: 0,
            });
        }
        assert!(closure.is_complete());
        closure
    }

    /// The trigger the collector found, with effects it could not prove.
    fn with_trigger(mut closure: MutationEffectClosureV1) -> MutationEffectClosureV1 {
        closure.mechanisms.push(MutationMechanismFact {
            scope: root(),
            owner: "APP".into(),
            name: "ORDERS_TOUCH".into(),
            object_id: Some(9),
            mechanism: MutationMechanism::DmlTrigger {
                timing: "BEFORE EACH ROW".into(),
                level: "ROW".into(),
                compound: false,
                columns: BTreeSet::new(),
            },
            metadata_sha256: HASH.into(),
            source_sha256: Some(HASH.into()),
            routine_closure_fingerprints: BTreeSet::new(),
            effects: RoutineEffectsV1::new([RoutineEffect::Unknown]),
            computation: MutationComputation::Unavailable {
                reason: MutationUnavailableReason::CatalogIncomplete,
            },
        });
        closure
    }

    /// A closure whose trigger family could not be read at all.
    fn triggers_unreadable(mut closure: MutationEffectClosureV1) -> MutationEffectClosureV1 {
        for observation in &mut closure.observations {
            if observation.source == MutationCatalogSource::Triggers {
                observation.computation = MutationComputation::Unavailable {
                    reason: MutationUnavailableReason::CatalogUnreadable,
                };
                observation.source_sha256 = None;
            }
        }
        assert!(!closure.is_complete());
        closure
    }

    fn admitted() -> AdmittedGrantTarget {
        admit_grant_target(
            &facts(),
            &[complete()],
            &GrantVerbs::parse(&["UPDATE"]).unwrap(),
            &BTreeSet::from([ColumnIdent::new("STATUS").unwrap()]),
        )
        .unwrap()
    }

    fn drift(closure: MutationEffectClosureV1) -> Result<(), ErrorEnvelope> {
        super::super::closure_drift(
            &admitted(),
            &facts(),
            &[closure],
            &GrantVerbs::parse(&["UPDATE"]).unwrap(),
            &BTreeSet::from([ColumnIdent::new("STATUS").unwrap()]),
        )
    }

    fn assert_generic_unavailable(error: &ErrorEnvelope) {
        assert_eq!(
            error.error_class,
            ErrorClass::ImpactDecisiveUnavailable,
            "{error:?}"
        );
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        let decisive = serde_json::to_value(error).unwrap()["impact_decisive"].clone();
        assert_eq!(decisive["field"], "mutation_effect_closure", "{decisive}");
        assert_eq!(decisive["reason"], "catalog_unavailable", "{decisive}");
    }

    #[test]
    fn unchanged_closure_passes() {
        assert!(drift(complete()).is_ok());
    }

    #[test]
    fn trigger_after_apply_is_named_and_suspends_the_grant() {
        // The live shape: the trigger's own effects are unproven, so the
        // closure is incomplete, and the trigger must still be the reason.
        let incomplete = with_trigger(complete());
        assert!(!incomplete.is_complete());
        // A complete closure that gained a trigger is named the same way.
        let mut proven = with_trigger(complete());
        proven.mechanisms[0].computation = MutationComputation::Computed;
        proven.mechanisms[0].effects = RoutineEffectsV1::new([]);
        proven.mechanisms[0].routine_closure_fingerprints = BTreeSet::from([HASH.to_owned()]);
        assert!(proven.is_complete());
        for closure in [incomplete, proven] {
            let error = drift(closure).unwrap_err();
            assert_eq!(error.error_class, ErrorClass::PolicyDenied, "{error:?}");
            assert_eq!(
                error.message,
                "GRANT_USER_DML_TRIGGER: DML trigger APP.ORDERS_TOUCH now fires on the grant \
                 target; the grant is suspended"
            );
            assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
            assert!(
                serde_json::to_value(&error).unwrap()["impact_decisive"].is_null(),
                "{error:?}"
            );

            // The use path suspends the grant on this refusal, as on any drift.
            let audit = AuditFile::new();
            let d = dispatcher(Box::new(Recording(Arc::new(Calls::default()))), &audit);
            run(async {
                let cx = Cx::current().unwrap();
                let state = d.state.lock(&cx).await.unwrap();
                let binding = grant_binding_for_context(&state, DispatchContext::default());
                let (id, _) = reference(
                    &state,
                    scoped(
                        binding.clone(),
                        fake_target(),
                        ClosureFingerprints::from_fingerprints([[1; 32]]),
                        LastDdlTime::new("2026-01-01T00:00:00").unwrap(),
                        false,
                        tenant_predicate(),
                    ),
                );
                let returned = super::super::suspend(&state.scoped_grants, &id, error.clone());
                assert_eq!(returned.message, error.message);
                assert!(matches!(
                    state.scoped_grants.get(&id, &binding),
                    Err(oraclemcp_guard::ScopedGrantLookupError::Suspended {
                        reason: SuspendReason::ClosureDrift
                    })
                ));
            });
        }
    }

    #[test]
    fn trigger_check_that_cannot_run_keeps_the_generic_answer() {
        // The trigger family is unreadable: no trigger can be named, so the
        // generic fail-closed answer stays.
        assert_generic_unavailable(&drift(triggers_unreadable(complete())).unwrap_err());
        // Another family is incomplete and no trigger was collected.
        let mut other = complete();
        other.observations[0].computation = MutationComputation::Unavailable {
            reason: MutationUnavailableReason::CatalogIncomplete,
        };
        assert_generic_unavailable(&drift(other).unwrap_err());
    }
}
