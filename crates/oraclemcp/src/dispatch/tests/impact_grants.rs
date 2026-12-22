use super::*;
use oraclemcp_db::{OracleBackend, OracleCell, OracleConnectionInfo};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[test]
fn preview_bucket_capacity_refill_and_retry_use_injected_time() {
    let start = Instant::now();
    let mut bucket = PreviewBucket::new(30, start);
    for _ in 0..30 {
        bucket.take_at(30, start).unwrap();
    }
    let error = bucket.take_at(30, start).unwrap_err();
    assert_eq!(error.error_class, ErrorClass::RateLimited);
    assert_eq!(error.retry_after_ms, Some(2000));
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    let error = bucket
        .take_at(30, start + Duration::from_millis(1999))
        .unwrap_err();
    assert_eq!(error.retry_after_ms, Some(1));
    bucket.take_at(30, start + Duration::from_secs(2)).unwrap();
    let full = start + Duration::from_secs(62);
    for _ in 0..30 {
        bucket.take_at(30, full).unwrap();
    }
    assert_eq!(
        bucket.take_at(30, full).unwrap_err().error_class,
        ErrorClass::RateLimited
    );
}

#[test]
fn preview_bucket_policy_change_never_refills_or_disables_admission() {
    let now = Instant::now();
    let mut bucket = PreviewBucket::new(1, now);
    bucket.take_at(1, now).unwrap();
    assert_eq!(
        bucket.take_at(30, now).unwrap_err().error_class,
        ErrorClass::RateLimited
    );
    assert_eq!(
        bucket.take_at(0, now).unwrap_err().error_class,
        ErrorClass::InvalidArguments
    );
    bucket.take_at(30, now + Duration::from_secs(2)).unwrap();
}

#[test]
fn require_impact_true_advisory_unavailable_refused() {
    for reason in [
        UnavailableReason::NoPrivilege,
        UnavailableReason::Timeout,
        UnavailableReason::Truncated,
    ] {
        let impact = ImpactV1 {
            cost: FieldStatus::Unavailable { reason },
            ..Default::default()
        };
        let error = check_advisory_impact(true, &impact).unwrap_err();
        assert_eq!(error.error_class, ErrorClass::ImpactAdvisoryUnavailable);
        assert_eq!(error.impact_advisory.as_ref().unwrap().field, "cost");
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    }
    for field in [
        "rows",
        "dependents",
        "effects",
        "sast",
        "cost",
        "locks",
        "reversibility",
    ] {
        let mut value = serde_json::to_value(ImpactV1::default()).unwrap();
        value[field] = json!({"status":"unavailable", "reason":"timeout"});
        let impact: ImpactV1 = serde_json::from_value(value).unwrap();
        let error = check_advisory_impact(true, &impact).unwrap_err();
        assert_eq!(error.impact_advisory.unwrap().field, field);
    }
}

#[test]
fn require_impact_false_advisory_unavailable_allowed() {
    let impact = ImpactV1 {
        cost: unavailable(UnavailableReason::ReadOnlyTxn),
        ..Default::default()
    };
    assert!(check_advisory_impact(false, &impact).unwrap().is_none());
}

#[test]
fn require_impact_true_only_unwired_missing_mints_and_discloses_coverage() {
    let mut facts = crate::dispatch::tests::unit_approval_binding(
        "coverage",
        ImpactGenerations {
            profile: 1,
            lane: 1,
        },
    );
    let action = ActionKind::ExecuteDdlAdmin;
    let impact = ImpactV1 {
        rows: FieldStatus::NotApplicable {
            reason: oraclemcp_guard::NotApplicableReason::NotDml,
        },
        dependents: computed(json!({"complete":true})),
        effects: computed(json!({"effects":["Unknown"]})),
        sast: FieldStatus::Estimated {
            value: json!({"findings":[]}),
        },
        reversibility: computed(json!({"kind":"irreversible"})),
        ..Default::default()
    };
    facts.decisive.statement_digest = computed(ActionEnvelopeV1::statement_digest("coverage"));
    let material = GrantMaterial::new("coverage", &facts).unwrap();
    let approval = DecisiveApproval::check(
        &material,
        &facts,
        &action,
        DecisiveMatrixContext {
            require_impact: true,
            ..Default::default()
        },
    )
    .unwrap()
    .with_advisory(true, &impact)
    .unwrap();
    let coverage = approval.strict_impact.as_ref().unwrap();
    assert_eq!(coverage.not_covered, ["cost", "locks"]);
    assert!(coverage.checked.iter().any(|field| field == "effects"));
    let grants = ExecGrantStore::new();
    let identity = ExecGrantBinding::new("s", "l", "p", 1);
    let token = issue_confirmation_grant(
        &grants,
        &identity,
        Some("test"),
        &approval,
        OperatingLevel::Ddl,
    );
    assert!(
        verify_execute_grant_reference(&token, &identity, Some("test"), OperatingLevel::Ddl)
            .is_some()
    );
    // Wiring either producer later automatically joins strict mode; this
    // makes a name-based cost/locks exclusion fail.
    for field in ["cost", "locks"] {
        let mut wired = impact.clone();
        if field == "cost" {
            wired.cost = unavailable(UnavailableReason::ReadOnlyTxn);
        } else {
            wired.locks = unavailable(UnavailableReason::Truncated);
        }
        assert_eq!(
            check_advisory_impact(true, &wired)
                .unwrap_err()
                .impact_advisory
                .unwrap()
                .field,
            field
        );
    }
}

#[derive(Default)]
struct FactConnection {
    queries: AtomicUsize,
    execution_identity_reads: AtomicUsize,
    schema_epoch: AtomicUsize,
    source_epoch: AtomicUsize,
    scn: AtomicUsize,
    trigger_count: AtomicUsize,
    trigger_enabled: AtomicBool,
    platform_drop_id: AtomicUsize,
    platform_identity_reads: AtomicUsize,
    trigger_effect_reads: AtomicUsize,
    source_unreadable: AtomicBool,
    object_absent: AtomicBool,
    forbid_code_catalog: AtomicBool,
    no_triggers: AtomicBool,
    pending_dependents: AtomicBool,
    lost_dependents: AtomicBool,
    dependent_rows: SyncMutex<Vec<OracleRow>>,
    dependency_owner: SyncMutex<Option<String>>,
}

fn row(cells: &[(&str, String)]) -> OracleRow {
    OracleRow {
        columns: cells
            .iter()
            .map(|(key, value)| {
                (
                    (*key).to_owned(),
                    OracleCell::new("VARCHAR2", Some(value.clone())),
                )
            })
            .collect(),
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for FactConnection {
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
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".into()),
            ..Default::default()
        })
    }
    async fn query_rows(
        &self,
        _: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.queries.fetch_add(1, Ordering::Relaxed);
        if sql == CatalogQueryId::SessionContext.spec().sql {
            return Ok(vec![row(&[
                ("SESSION_USER", "APP0".into()),
                (
                    "CURRENT_SCHEMA",
                    format!("APP{}", self.schema_epoch.load(Ordering::Relaxed)),
                ),
                ("EDITION_NAME", "ORA$BASE".into()),
            ])]);
        }
        if sql == CatalogQueryId::ExecutionIdentity.spec().sql {
            self.execution_identity_reads
                .fetch_add(1, Ordering::Relaxed);
            return Ok(vec![row(&[
                ("DBID", "1".into()),
                ("CON_DBID", "2".into()),
                ("CON_ID", "3".into()),
                ("CON_NAME", "FREEPDB1".into()),
                ("DB_UNIQUE_NAME", "FREE".into()),
                ("INSTANCE_NAME", "free".into()),
                ("INSTANCE_NUMBER", "1".into()),
            ])]);
        }
        if sql == CatalogQueryId::PdbIdentity.spec().sql {
            return Ok(vec![row(&[
                ("DBID", "1".into()),
                ("CON_UID", "2".into()),
                ("INSTANCE_NAME", "free".into()),
                ("INSTANCE_NUMBER", "1".into()),
            ])]);
        }
        let platform_id = self.platform_drop_id.load(Ordering::Relaxed);
        if platform_id > 0 {
            if sql == CatalogQueryId::DdlDropTriggerIdentity.spec().sql {
                self.platform_identity_reads.fetch_add(1, Ordering::Relaxed);
                assert_eq!(binds, &[OracleBind::from("SYS"), OracleBind::from("TRG")]);
                return Ok(vec![row(&[
                    ("OWNER", "SYS".into()),
                    ("OBJECT_NAME", "TRG".into()),
                    ("OBJECT_ID", platform_id.to_string()),
                    ("LAST_DDL_TIME", "2026-10-31T12:00:00".into()),
                    ("STATUS", "VALID".into()),
                    ("ORACLE_MAINTAINED", "Y".into()),
                ])]);
            }
            if sql == CatalogQueryId::ClosureIdentity.spec().sql {
                return Ok(vec![row(&[
                    ("DBID", "1".into()),
                    ("CONTAINER_NAME", "FREEPDB1".into()),
                    ("EDITION_NAME", "ORA$BASE".into()),
                ])]);
            }
            if sql == CatalogQueryId::DdlSessionContext.spec().sql {
                return Ok(vec![row(&[
                    ("SESSION_USER", "APP0".into()),
                    ("CURRENT_SCHEMA", "APP0".into()),
                ])]);
            }
            if sql == CatalogQueryId::DdlTriggers.spec().sql {
                return Ok(vec![row(&[
                    ("OWNER", "SYS".into()),
                    ("TRIGGER_NAME", "TRG".into()),
                    ("STATUS", "ENABLED".into()),
                    ("BASE_OBJECT_TYPE", "DATABASE".into()),
                    ("TABLE_OWNER", "SYS".into()),
                    ("TRIGGER_TYPE", "BEFORE EVENT".into()),
                    ("TRIGGERING_EVENT", "DROP".into()),
                    ("ACTION_TYPE", "PL/SQL".into()),
                    ("CROSSEDITION", "NO".into()),
                    ("WHEN_CLAUSE", String::new()),
                ])]);
            }
        }
        if sql == CatalogQueryId::ClosureTriggers.spec().sql
            || sql == CatalogQueryId::DdlTriggers.spec().sql
        {
            if self.no_triggers.load(Ordering::Relaxed) {
                return Ok(Vec::new());
            }
            return Ok((0..self.trigger_count.load(Ordering::Relaxed).max(1))
                .map(|index| {
                    row(&[
                        ("OWNER", "APP".into()),
                        ("TRIGGER_NAME", format!("TRG{index}")),
                        (
                            "STATUS",
                            if self.trigger_enabled.load(Ordering::Relaxed) {
                                "ENABLED"
                            } else {
                                "DISABLED"
                            }
                            .into(),
                        ),
                    ])
                })
                .collect());
        }
        if sql == CatalogQueryId::ClosureSource.spec().sql {
            if self.source_unreadable.load(Ordering::Relaxed) {
                return Err(DbError::ServerQuery(
                    "ORA-01031: synthetic source unavailable".into(),
                ));
            }
            return Ok(vec![row(&[
                ("LINE", "1".into()),
                (
                    "TEXT",
                    format!("source {}", self.source_epoch.load(Ordering::Relaxed)),
                ),
            ])]);
        }
        if sql == CatalogQueryId::ClosureMemberObject.spec().sql
            && let Some(OracleBind::String(owner)) = binds.first()
        {
            if owner == "SYS" && binds.get(1) == Some(&OracleBind::from("TRG")) {
                self.trigger_effect_reads.fetch_add(1, Ordering::Relaxed);
            }
            *self.dependency_owner.lock().unwrap() = Some(owner.clone());
        }
        if sql == CatalogQueryId::ClosureMemberObject.spec().sql
            || sql == CatalogQueryId::CreateTargetUserObject.spec().sql
        {
            return Ok(if self.object_absent.load(Ordering::Relaxed) {
                Vec::new()
            } else {
                vec![row(&[
                    ("OBJECT_ID", "1".into()),
                    ("STATUS", "VALID".into()),
                    ("LAST_DDL_TIME", "2026-10-31T00:00:00".into()),
                ])]
            });
        }
        if sql == CatalogQueryId::DependentsTransitive.spec().sql
            || sql == CatalogQueryId::ClosureCompilerSettings.spec().sql
        {
            if sql == CatalogQueryId::DependentsTransitive.spec().sql
                && self.pending_dependents.load(Ordering::Relaxed)
            {
                return std::future::pending().await;
            }
            if sql == CatalogQueryId::DependentsTransitive.spec().sql
                && self.lost_dependents.load(Ordering::Relaxed)
            {
                return Err(DbError::ConnectionLost(
                    "ORA-03113: end-of-file on communication channel".into(),
                ));
            }
            assert!(
                !self.forbid_code_catalog.load(Ordering::Relaxed),
                "plain table facts must not scan stored-code catalogs"
            );
            if sql == CatalogQueryId::DependentsTransitive.spec().sql
                && let Some(OracleBind::String(json)) = binds.first()
            {
                let roots: Value = serde_json::from_str(json).unwrap();
                *self.dependency_owner.lock().unwrap() =
                    roots[0]["owner"].as_str().map(str::to_owned);
                return Ok(self.dependent_rows.lock().unwrap().clone());
            }
            return Ok(Vec::new());
        }
        panic!("unexpected query outside the decisive fact allow-list");
    }
    async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
        panic!("fact revalidation must never execute candidate SQL");
    }
    async fn commit(&self, _: &Cx) -> Result<(), DbError> {
        panic!("fact probe committed")
    }
    async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
        panic!("fact probe rolled back")
    }
}

fn run_with_cx<F, Fut, T>(body: F) -> T
where
    F: FnOnce(Cx) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap();
    runtime.block_on(async move { body(Cx::current().unwrap()).await })
}

#[test]
fn operator_edition_destination_reads_the_execution_connection_and_refuses_drift() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        let mut approved = oraclemcp_guard::ImpactBindingV1::default();
        let field = DecisiveField::ExecutionIdentity;
        let missing = reviewed_edition_destination(&cx, &conn, &approved)
            .await
            .unwrap_err();
        assert_eq!(missing.error_class, ErrorClass::ImpactDecisiveUnavailable);
        assert_eq!(conn.queries.load(Ordering::Relaxed), 0);

        let identity = |instance: &str| {
            let observed = row(&[
                ("DBID", "1".into()),
                ("CON_DBID", "2".into()),
                ("CON_ID", "3".into()),
                ("CON_NAME", "FREEPDB1".into()),
                ("DB_UNIQUE_NAME", "FREE".into()),
                ("INSTANCE_NAME", instance.into()),
                ("INSTANCE_NUMBER", "1".into()),
            ]);
            oraclemcp_db::catalog_facts::execution_identity(&[observed]).unwrap()
        };
        let current = identity("free");
        approved
            .decisive
            .action_fields
            .insert(field, FieldStatus::Computed { value: current });
        assert_eq!(
            reviewed_edition_destination(&cx, &conn, &approved)
                .await
                .unwrap(),
            current
        );
        approved.decisive.action_fields.insert(
            field,
            FieldStatus::Computed {
                value: identity("peer"),
            },
        );
        let changed = reviewed_edition_destination(&cx, &conn, &approved)
            .await
            .unwrap_err();
        assert_eq!(changed.error_class, ErrorClass::RepreviewRequired);
        assert_eq!(
            changed.statement_outcome,
            Some(StatementOutcome::NotStarted)
        );
        assert_eq!(changed.impact_decisive.unwrap().field, "execution_identity");
        assert_eq!(conn.execution_identity_reads.load(Ordering::Relaxed), 2);
        assert_eq!(conn.queries.load(Ordering::Relaxed), 2);
    });
}

#[test]
fn snapshot_display_estimate_commits_complete_inputs_only() {
    use oraclemcp_guard::{RowEstimate, RowEstimateKind, ScnBounds};
    let statement = computed([1; 32]);
    let binds = computed([2; 32]);
    let rows = FieldStatus::Estimated {
        value: RowEstimate {
            kind: RowEstimateKind::SnapshotEstimate,
            value: 7,
            scn: ScnBounds::Window {
                scn_before: 10,
                scn_after: 11,
            },
            profile_generation: 1,
        },
    };
    let original = row_commitment(&rows, &statement, &binds);
    assert!(matches!(original, FieldStatus::Computed { .. }));
    let FieldStatus::Estimated { mut value } = rows else {
        unreachable!()
    };
    value.scn = ScnBounds::Window {
        scn_before: 20,
        scn_after: 21,
    };
    assert_eq!(
        original,
        row_commitment(
            &FieldStatus::Estimated {
                value: value.clone()
            },
            &statement,
            &binds
        )
    );
    value.value += 1;
    assert_ne!(
        original,
        row_commitment(
            &FieldStatus::Estimated {
                value: value.clone()
            },
            &statement,
            &binds
        )
    );
    value.kind = RowEstimateKind::Estimated;
    assert!(matches!(
        row_commitment(&FieldStatus::Estimated { value }, &statement, &binds),
        FieldStatus::Unavailable { .. }
    ));
    for reason in [
        UnavailableReason::Timeout,
        UnavailableReason::Truncated,
        UnavailableReason::NoPrivilege,
    ] {
        assert_eq!(
            row_commitment(&FieldStatus::Unavailable { reason }, &statement, &binds),
            unavailable(reason)
        );
    }
}

#[cfg(feature = "plsql-intelligence")]
struct NativeFieldObserver<'a> {
    conn: &'a dyn OracleConnection,
    dependency_reads: AtomicUsize,
    executions: AtomicUsize,
}

/// A second Oracle session observes the blocked fixture query before the
/// field deadline starts and releases its run-owned pipe after measurement.
#[cfg(feature = "plsql-intelligence")]
#[test]
#[ignore = "requires local FREE23 and a catalog-capable fixture account"]
fn impact_time_budget_respected_live() {
    use oraclemcp_db::{OracleConnectOptions, connect_oracle};
    use oraclemcp_guard::{FieldBudget, FieldCaps, FieldMeasure};
    let reactor = asupersync::runtime::reactor::create_reactor().unwrap();
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(reactor)
        .build()
        .unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let dsn = std::env::var("ORACLEMCP_TEST_DSN").expect("explicit local FREE23 DSN");
        assert!(dsn.contains(":1523/") && dsn.to_ascii_uppercase().contains("FREEPDB1"));
        let options = OracleConnectOptions {
            connect_string: dsn,
            username: Some(std::env::var("ORACLEMCP_TEST_USER").unwrap()),
            password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").unwrap()),
            ..Default::default()
        };
        let conn = connect_oracle(&cx, options.clone()).await.unwrap();
        let observer = connect_oracle(&cx, options).await.unwrap();
        assert_eq!(conn.backend(), OracleBackend::RustOracle);
        let identity = conn
            .query_rows(
                &cx,
                "SELECT SYS_CONTEXT('USERENV','SID') AS SID FROM SYS.DUAL",
                &[],
            )
            .await
            .unwrap();
        let sid = identity[0].parse_i64("SID").unwrap();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let binds = [OracleBind::String(format!("OMCP_W169_{sid}_{nonce}"))];
        let mut blocked = Box::pin(conn.query_rows(
            &cx,
            "SELECT SYS.DBMS_PIPE.RECEIVE_MESSAGE(:1,10) AS WAIT_RESULT FROM SYS.DUAL",
            &binds,
        ));
        let mut observation = Box::pin(async {
            for _ in 0..100 {
                let rows = observer
                    .query_rows(
                        &cx,
                        "SELECT COUNT(*) AS WAITERS FROM SYS.V_$SESSION \
                         WHERE SID = :1 AND EVENT = 'pipe get' AND STATE = 'WAITING'",
                        &[OracleBind::I64(sid)],
                    )
                    .await
                    .unwrap();
                if rows[0].parse_i64("WAITERS") == Some(1) {
                    return true;
                }
            }
            false
        });
        // Start the field deadline only after Oracle reports the blocked wait.
        let entered = std::future::poll_fn(|task| {
            if let std::task::Poll::Ready(result) = blocked.as_mut().poll(task) {
                panic!("fixture pipe wait ended before observation: {result:?}");
            }
            observation.as_mut().poll(task)
        })
        .await;
        assert!(
            entered,
            "observer never saw the fixture SID waiting on its pipe"
        );
        drop(observation);

        let budget = Duration::from_millis(300);
        let caps = FieldCaps {
            max_depth: 0,
            max_count: 1,
        };
        let started = Instant::now();
        let field = FieldBudget::run(started + budget, caps, async {
            FieldMeasure {
                value: blocked.await,
                depth: 0,
                count: 1,
            }
        })
        .await;
        let elapsed = started.elapsed();

        observer
            .execute(
                &cx,
                "BEGIN SYS.DBMS_PIPE.PACK_MESSAGE('release'); \
                 IF SYS.DBMS_PIPE.SEND_MESSAGE(:1,1) <> 0 THEN \
                 RAISE_APPLICATION_ERROR(-20001,'test pipe release failed'); END IF; END;",
                &binds,
            )
            .await
            .expect("release the run-owned pipe after measurement");
        if let Err(error) = conn.close(&cx).await {
            tracing::warn!(%error, "blocked fixture session disposal");
        }
        drop(conn);
        observer.close(&cx).await.unwrap();
        assert!(
            matches!(
                field,
                FieldStatus::Unavailable {
                    reason: UnavailableReason::Timeout
                }
            ),
            "expected the blocked field to report unavailable(timeout), got {field:?}"
        );
        assert!(
            elapsed >= budget && elapsed < Duration::from_secs(3),
            "300ms field deadline returned after {elapsed:?}"
        );
    });
}

#[cfg(feature = "plsql-intelligence")]
#[async_trait::async_trait(?Send)]
impl OracleConnection for NativeFieldObserver<'_> {
    fn backend(&self) -> OracleBackend {
        self.conn.backend()
    }
    async fn close(&self, cx: &Cx) -> Result<(), DbError> {
        self.conn.close(cx).await
    }
    async fn ping(&self, cx: &Cx) -> Result<(), DbError> {
        self.conn.ping(cx).await
    }
    async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.conn.describe(cx).await
    }
    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.conn.query_rows(cx, sql, binds).await
    }
    async fn query_rows_with_provenance(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        origin: oraclemcp_db::ReadQueryProvenance,
        options: Option<&oraclemcp_db::SerializeOptions>,
    ) -> Result<Vec<OracleRow>, DbError> {
        if origin
            == oraclemcp_db::ReadQueryProvenance::Catalog(CatalogQueryId::DependentsTransitive)
        {
            self.dependency_reads.fetch_add(1, Ordering::Relaxed);
        }
        self.conn
            .query_rows_with_provenance(cx, sql, binds, origin, options)
            .await
    }
    async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
        self.executions.fetch_add(1, Ordering::Relaxed);
        Err(DbError::Internal(
            "field probe attempted candidate execution".into(),
        ))
    }
    async fn commit(&self, _: &Cx) -> Result<(), DbError> {
        panic!("field probe committed")
    }
    async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
        panic!("field probe rolled back")
    }
}

#[cfg(feature = "plsql-intelligence")]
#[test]
#[ignore = "requires the local FREE23 lab and run-owned DDL fixtures"]
fn ddl_padded_to_timeout_refused() {
    run_with_cx(|cx| async move {
        use oraclemcp_db::{OracleConnectOptions, RustOracleConnection};
        let options = OracleConnectOptions {
            connect_string: std::env::var("ORACLEMCP_TEST_DSN").unwrap(),
            username: Some(std::env::var("ORACLEMCP_TEST_USER").unwrap()),
            password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").unwrap()),
            call_timeout: Some(Duration::from_secs(10)),
            ..Default::default()
        };
        assert_eq!(options.connect_string, "localhost:1523/FREEPDB1");
        let conn = RustOracleConnection::connect(&cx, options.clone())
            .await
            .unwrap();
        let owner = conn.describe(&cx).await.unwrap().current_schema.unwrap();
        let run = oraclemcp_db::PlanStatementId::generate().unwrap();
        let prefix = format!("OMCPB_{}", &run.as_str()[5..13]);
        let names = (0..9)
            .map(|index| format!("{prefix}_{index}"))
            .collect::<Vec<_>>();
        let qualify = |name: &str| format!("\"{owner}\".\"{name}\"");
        let mut created = Vec::new();
        let result: Result<(), String> = async {
            for (index, name) in names.iter().enumerate() {
                let source = if index == 0 {
                    "SYS.DUAL".into()
                } else {
                    qualify(&names[index - 1])
                };
                conn.execute(
                    &cx,
                    &format!("CREATE VIEW {} AS SELECT 1 N FROM {source}", qualify(name)),
                    &[],
                )
                .await
                .map_err(|e| e.to_string())?;
                created.push(name.clone());
            }
            let binding = ExecGrantBinding::new("timeout-session", "timeout-lane", "fixture", 1);
            let scoped = ScopedGrantStore::new();
            let quarantine = SyncMutex::new(None);
            let observer = NativeFieldObserver {
                conn: &conn,
                dependency_reads: AtomicUsize::new(0),
                executions: AtomicUsize::new(0),
            };
            let context = FactProbeContext {
                is_preview: true,
                dependency_budget: Duration::from_millis(1),
                current_schema: Some(&owner),
                ..context(&cx, &observer, &binding, &scoped, &quarantine)
            };
            let candidate = format!("ALTER VIEW {} COMPILE", qualify(&names[0]));
            let error = match BoundImpact::capture(
                context,
                &candidate,
                "timeout-envelope",
                &[],
                None,
                None,
                None,
            )
            .await
            {
                Err(error) => error,
                Ok(_) => return Err("over-budget DDL probe returned an approval binding".into()),
            };
            if error.error_class != ErrorClass::ImpactDecisiveUnavailable
                || error.statement_outcome != Some(StatementOutcome::NotStarted)
                || !error.impact_decisive.as_ref().is_some_and(|detail| {
                    detail.field == "dependents" && detail.reason == "timeout"
                })
            {
                return Err(format!(
                    "expected a typed dependency timeout before execution, got {error:?}"
                ));
            }
            if observer.dependency_reads.load(Ordering::Relaxed) == 0
                || observer.executions.load(Ordering::Relaxed) != 0
                || quarantine.lock().unwrap().is_none()
            {
                return Err(
                    "expected a timed-out catalog read, a quarantined wire and zero executions"
                        .to_owned(),
                );
            }
            Ok(())
        }
        .await;
        // A timed-out read's wire is retired; cleanup gets its own physical
        // connection rather than sending DDL over that uncertain session.
        let close = conn.close(&cx).await;
        let cleanup = RustOracleConnection::connect(&cx, options).await.unwrap();
        for name in created.iter().rev() {
            cleanup
                .execute(&cx, &format!("DROP VIEW {}", qualify(name)), &[])
                .await
                .unwrap();
        }
        cleanup.close(&cx).await.unwrap();
        close.unwrap();
        result.unwrap();
    });
}

fn context<'a>(
    cx: &'a Cx,
    conn: &'a dyn OracleConnection,
    binding: &'a ExecGrantBinding,
    grants: &'a ScopedGrantStore,
    quarantine: &'a SyncMutex<Option<ConnectionQuarantine>>,
) -> FactProbeContext<'a> {
    FactProbeContext {
        cx,
        conn,
        binding,
        generations: ImpactGenerations {
            profile: binding.generation,
            lane: binding.generation,
        },
        policy: None,
        policy_provider: None,
        current_schema: Some("APP0"),
        quarantine,
        scoped_grants: grants,
        active_profile: Some("test"),
        is_preview: false,
        dependency_budget: DEFAULT_REQUEST_TIMEOUT,
        require_impact: false,
        named_target: None,
        advisory: None,
    }
}

#[test]
fn dependency_budget_never_extends_the_request_or_default_ceiling() {
    let request = RequestBudget::from_profile(Time::ZERO, Some(60));
    assert_eq!(
        dependency_read_budget(None, &request, Time::ZERO),
        DEFAULT_REQUEST_TIMEOUT
    );
    assert_eq!(
        dependency_read_budget(None, &request, Time::from_secs(59)),
        Duration::from_secs(1)
    );
    assert_eq!(
        dependency_read_budget(None, &request, Time::from_secs(61)),
        Duration::ZERO
    );
}

#[test]
fn configured_dependency_deadline_refuses_ddl_with_time_left_in_request() {
    run_with_cx(|cx| async move {
        let config = OracleMcpConfig::from_toml_str(
            r#"[[profiles]]
name = "ddl"
connect_string = "localhost/test"
max_level = "DDL"
impact_dependency_timeout_ms = 1
"#,
        )
        .unwrap();
        let conn = FactConnection::default();
        conn.pending_dependents.store(true, Ordering::Relaxed);
        let mut level = SessionLevelState::new(OperatingLevel::Ddl, false);
        level.set_current_level(OperatingLevel::Ddl).unwrap();
        let dispatcher =
            OracleDispatcher::new_with_profile_level(Box::new(conn), Some("ddl".into()), level)
                .with_profile_drain_state(ProfileDrainState::from_config(config));
        let recorded = std::cell::Cell::new(false);
        let preview = dispatcher.dispatch_with_cx_inner(
            &cx,
            DispatchContext::default(),
            "oracle_preview_sql",
            json!({"sql": "ALTER TABLE APP0.T ADD X NUMBER", "timeout_seconds": 30}),
            &recorded,
        );
        let error = asupersync::time::timeout(
            asupersync::time::wall_now(),
            Duration::from_secs(3),
            preview,
        )
        .await
        .expect("dependency read must finish within its field budget")
        .unwrap_err();
        assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        let detail = error.impact_decisive.unwrap();
        assert_eq!(
            (detail.field.as_str(), detail.reason.as_str()),
            ("dependents", "timeout")
        );
        assert!(dispatcher.quarantine.lock().unwrap().is_some());
    });
}

#[test]
fn decisive_dependency_timeout_is_typed_and_does_not_mint() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        conn.pending_dependents.store(true, Ordering::Relaxed);
        let identity = ExecGrantBinding::new("timeout", "lane", "subject", 1);
        let scoped = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let context = FactProbeContext {
            is_preview: true,
            dependency_budget: Duration::from_millis(1),
            ..context(&cx, &conn, &identity, &scoped, &quarantine)
        };
        let error = match BoundImpact::capture(
            context,
            "ALTER TABLE APP0.T ADD X NUMBER",
            "timeout-envelope",
            &[],
            None,
            None,
            None,
        )
        .await
        {
            Err(error) => error,
            Ok(_) => panic!("pending decisive field produced a binding"),
        };
        assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        let detail = error.impact_decisive.unwrap();
        assert_eq!(
            (detail.field.as_str(), detail.reason.as_str()),
            ("dependents", "timeout")
        );
        assert_eq!(conn.execution_identity_reads.load(Ordering::Relaxed), 1);
        assert_eq!(conn.queries.load(Ordering::Relaxed), 5);
        assert!(quarantine.lock().unwrap().is_some());
    });
}

#[test]
fn lost_dependents_wire_reports_an_unexecuted_unsynchronized_preflight() {
    run_with_cx(|cx| async move {
        for is_preview in [false, true] {
            let conn = FactConnection::default();
            conn.lost_dependents.store(true, Ordering::Relaxed);
            let identity = ExecGrantBinding::new("lost", "lane", "subject", 1);
            let scoped = ScopedGrantStore::new();
            let quarantine = SyncMutex::new(None);
            let context = FactProbeContext {
                is_preview,
                ..context(&cx, &conn, &identity, &scoped, &quarantine)
            };
            let captured = BoundImpact::capture(
                context,
                "ALTER TABLE APP0.T ADD X NUMBER",
                "lost-envelope",
                &[],
                None,
                None,
                None,
            )
            .await;
            // Either way the unsynchronized wire is retired before reuse.
            assert!(quarantine.lock().unwrap().is_some(), "preview={is_preview}");
            if is_preview {
                // R36: a preview keeps the dependency loss as an observation.
                assert!(captured.is_ok(), "preview stays advisory");
                continue;
            }
            let Err(error) = captured else {
                panic!("a lost wire produced approval material");
            };
            assert_eq!(error.error_class, ErrorClass::ConnectionFailed, "{error:?}");
            assert_eq!(
                error.statement_outcome,
                Some(StatementOutcome::ProtocolUnsynchronized)
            );
            assert!(
                error.message.contains("no statement was executed"),
                "{}",
                error.message
            );
        }
    });
}

#[test]
fn token_fields_sign_decisive_digest_tamper_refused() {
    let binding = ExecGrantBinding::new("s", "l", "p", 1);
    let mut material =
        GrantMaterial::new("unit signing fixture", &ImpactBindingV1::default()).unwrap();
    material.sql_digest = [6; 32];
    material.decisive_digest = [7; 32];
    let token = sign_execute_grant_reference(
        "grant",
        &binding,
        Some("test"),
        OperatingLevel::ReadWrite,
        &material,
    );
    assert_eq!(
        verify_execute_grant_reference(&token, &binding, Some("test"), OperatingLevel::ReadWrite)
            .map(|reference| reference.raw_id)
            .as_deref(),
        Some("grant")
    );
    for at in [token.find('~').unwrap() + 1, token.rfind('~').unwrap() + 1] {
        let mut edited = token.clone().into_bytes();
        edited[at] = if edited[at] == b'0' { b'1' } else { b'0' };
        assert!(
            verify_execute_grant_reference(
                std::str::from_utf8(&edited).unwrap(),
                &binding,
                Some("test"),
                OperatingLevel::ReadWrite
            )
            .is_none()
        );
    }
    let mut changed_sql = material.clone();
    changed_sql.sql_digest = [8; 32];
    let mut changed_decisive = material.clone();
    changed_decisive.decisive_digest = [8; 32];
    for changed in [changed_sql, changed_decisive] {
        assert_ne!(
            execute_grant_token_fields(
                &binding,
                Some("test"),
                OperatingLevel::ReadWrite,
                &material.sql_digest,
                &material.decisive_digest,
            ),
            execute_grant_token_fields(
                &binding,
                Some("test"),
                OperatingLevel::ReadWrite,
                &changed.sql_digest,
                &changed.decisive_digest
            ),
        );
    }
}

#[test]
fn public_digest_cannot_relabel_a_different_private_fact_snapshot() {
    let original = super::super::tests::unit_approval_binding(
        "unit envelope",
        ImpactGenerations {
            profile: 1,
            lane: 1,
        },
    );
    let mut material = GrantMaterial::new("unit action", &original).unwrap();
    let mut different = original;
    different
        .decisive
        .action_fields
        .insert(DecisiveField::MutationEffectClosure, computed([0xab; 32]));
    material.decisive_digest = different.decisive_digest().unwrap();
    let error = match DecisiveApproval::check(
        &material,
        &different,
        &ActionKind::ExecuteDml,
        DecisiveMatrixContext {
            dml_rows_supported: true,
            ..Default::default()
        },
    ) {
        Err(error) => error,
        Ok(_) => panic!("a public digest relabelled a different retained proof"),
    };
    assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
}

#[test]
fn revalidate_scn_advance_does_not_invalidate() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        let binding = ExecGrantBinding::new("s", "l", "p", 1);
        let grants = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let context = context(&cx, &conn, &binding, &grants, &quarantine);
        let captured = BoundImpact::capture(
            context,
            "UPDATE APP0.T SET X=:1 WHERE ID=:2",
            "envelope",
            &[],
            None,
            None,
            None,
        )
        .await
        .unwrap();
        conn.scn.store(9000, Ordering::Relaxed);
        captured.revalidate(context).await.unwrap();
        let mut observations_changed = captured.binding.clone();
        observations_changed.observations.scn_bounds = Some(oraclemcp_guard::ScnBounds::Window {
            scn_before: 9000,
            scn_after: 9001,
        });
        assert_eq!(
            observations_changed.decisive_digest().unwrap(),
            captured.material.decisive_digest
        );
    });
}

#[test]
fn revalidation_query_count_bounded_per_action() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        conn.trigger_count
            .store(MAX_TRIGGER_FACTS, Ordering::Relaxed);
        let binding = ExecGrantBinding::new("s", "l", "p", 1);
        let grants = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let context = context(&cx, &conn, &binding, &grants, &quarantine);
        for sql in [
            "UPDATE APP0.T SET X=1 WHERE ID=2",
            "ALTER PROCEDURE APP0.P COMPILE",
            "CREATE OR REPLACE PROCEDURE APP0.P AS BEGIN NULL; END;",
            "BEGIN NULL; END;",
        ] {
            let before = conn.queries.load(Ordering::Relaxed);
            let captured = BoundImpact::capture(context, sql, "envelope", &[], None, None, None)
                .await
                .unwrap();
            let count = conn.queries.load(Ordering::Relaxed) - before;
            assert_eq!(Some(count), captured.query_count);
            assert!(count <= captured.probe.query_bound());
            let before = conn.queries.load(Ordering::Relaxed);
            captured.revalidate(context).await.unwrap();
            assert!(conn.queries.load(Ordering::Relaxed) - before <= captured.probe.query_bound());
        }
    });
}

#[test]
fn plain_table_fact_snapshots_use_five_reads_and_skip_stored_code() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        conn.forbid_code_catalog.store(true, Ordering::Relaxed);
        conn.no_triggers.store(true, Ordering::Relaxed);
        let binding = ExecGrantBinding::new("s", "l", "p", 1);
        let grants = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let context = context(&cx, &conn, &binding, &grants, &quarantine);
        for sql in [
            "UPDATE APP0.T SET X=:1 WHERE ID=:2",
            "INSERT INTO APP0.T (ID) VALUES (:1)",
            "CREATE TABLE APP0.NEW_T (ID NUMBER)",
        ] {
            conn.object_absent
                .store(sql.starts_with("CREATE"), Ordering::Relaxed);
            let reads = || {
                (
                    conn.queries.load(Ordering::Relaxed),
                    conn.execution_identity_reads.load(Ordering::Relaxed),
                )
            };
            let (before, identity) = reads();
            let captured = BoundImpact::capture(context, sql, "envelope", &[], None, None, None)
                .await
                .unwrap();
            assert_eq!(reads(), (before + 5, identity + 1));
            captured.revalidate(context).await.unwrap();
            assert_eq!(reads(), (before + 10, identity + 2));
        }
    });
}

#[test]
fn governed_drop_rechecks_platform_identity_before_execution() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        conn.platform_drop_id.store(42, Ordering::Relaxed);
        conn.dependent_rows.lock().unwrap().push(row(&[
            ("ROW_KIND", "object".into()),
            ("OWNER", "APP0".into()),
            ("NAME", "T".into()),
            ("TYPE", "TABLE".into()),
            ("OBJECT_ID", "1".into()),
            ("STATUS", "VALID".into()),
            ("LAST_DDL_TIME", "2026-10-31T00:00:00".into()),
        ]));
        let binding = ExecGrantBinding::new("drop", "lane", "subject", 1);
        let grants = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let context = context(&cx, &conn, &binding, &grants, &quarantine);
        let sql = "DROP TABLE APP0.T";
        let prepare = async |context| {
            BoundImpact::capture(context, sql, "drop", &[], None, None, None)
                .await
                .unwrap()
                .prepare_action(
                    context,
                    sql,
                    ActionKind::ExecuteDdlAdmin,
                    None,
                    ApprovalMode {
                        commit: true,
                        hold: false,
                        non_transactional: true,
                    },
                )
                .await
        };
        let preview = prepare(FactProbeContext {
            is_preview: true,
            ..context
        })
        .await
        .unwrap();
        assert!(matches!(
            preview.binding.decisive.action_fields[&DecisiveField::DdlEffectClosure],
            FieldStatus::Computed { .. }
        ));
        preview.revalidate(context).await.unwrap();
        let strict = FactProbeContext {
            require_impact: true,
            ..context
        };
        assert_eq!(
            preview.revalidate(strict).await.unwrap_err().error_class,
            ErrorClass::RepreviewRequired
        );
        conn.source_unreadable.store(true, Ordering::Relaxed);
        let platform_reads = conn.platform_identity_reads.load(Ordering::Relaxed);
        assert!(platform_reads > 0);
        assert_eq!(conn.trigger_effect_reads.load(Ordering::Relaxed), 0);
        let strict_refusal = prepare(strict)
            .await
            .err()
            .expect("strict DROP requires full trigger effects");
        assert_eq!(
            strict_refusal.error_class,
            ErrorClass::ImpactDecisiveUnavailable
        );
        #[cfg(feature = "plsql-intelligence")]
        assert_eq!(
            strict_refusal.impact_decisive.unwrap().field,
            "ddl_effect_closure"
        );
        assert!(conn.trigger_effect_reads.load(Ordering::Relaxed) > 0);
        assert_eq!(
            conn.platform_identity_reads.load(Ordering::Relaxed),
            platform_reads
        );
        conn.source_unreadable.store(false, Ordering::Relaxed);
        conn.platform_drop_id.store(43, Ordering::Relaxed);
        let drift = preview.revalidate(context).await.unwrap_err();
        assert_eq!(drift.error_class, ErrorClass::RepreviewRequired);
        assert_eq!(drift.impact_decisive.unwrap().field, "ddl_effect_closure");
    });
}

#[test]
fn table_ddl_captures_dependent_facts_and_refuses_drift_without_consuming_grant() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        conn.no_triggers.store(true, Ordering::Relaxed);
        let object_row = |name: &str, kind: &str, id: u64, status: &str| {
            row(&[
                ("ROW_KIND", "object".into()),
                ("OWNER", "APP0".into()),
                ("NAME", name.into()),
                ("TYPE", kind.into()),
                ("OBJECT_ID", id.to_string()),
                ("STATUS", status.into()),
                ("LAST_DDL_TIME", "2026-10-31T00:00:00".into()),
            ])
        };
        let mut edge = row(&[
            ("ROW_KIND", "dependency".into()),
            ("OWNER", "APP0".into()),
            ("NAME", "T_VIEW".into()),
            ("TYPE", "VIEW".into()),
            ("REFERENCED_OWNER", "APP0".into()),
            ("REFERENCED_NAME", "T".into()),
            ("REFERENCED_TYPE", "TABLE".into()),
            ("REFERENCED_OBJECT_ID", "1".into()),
            ("DEPENDENCY_TYPE", "HARD".into()),
        ]);
        edge.columns.push((
            "REFERENCED_LINK_NAME".into(),
            OracleCell::new("VARCHAR2", None),
        ));
        let source = "SELECT X FROM APP0.T";
        *conn.dependent_rows.lock().unwrap() = vec![
            object_row("T", "TABLE", 1, "VALID"),
            object_row("T_VIEW", "VIEW", 2, "VALID"),
            edge,
            row(&[
                ("ROW_KIND", "source".into()),
                ("OWNER", "APP0".into()),
                ("NAME", "T_VIEW".into()),
                ("TYPE", "VIEW".into()),
                ("OBJECT_ID", "2".into()),
                ("LINE", "1".into()),
                ("TEXT", source.into()),
                ("SOURCE_LINES", "1".into()),
                ("SOURCE_LENGTH", source.len().to_string()),
            ]),
        ];
        let binding = ExecGrantBinding::new("s", "l", "p", 1);
        let scoped = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let context = context(&cx, &conn, &binding, &scoped, &quarantine);
        let sql = "ALTER TABLE APP0.T ADD Y NUMBER";
        let preview = BoundImpact::capture(context, sql, "envelope", &[], None, None, None)
            .await
            .unwrap();
        let FieldStatus::Computed { value: objects } = &preview.binding.decisive.objects else {
            panic!("existing table DDL must capture its dependent objects");
        };
        let dependent = objects
            .iter()
            .find(|object| {
                object.identity
                    == computed(serde_json::to_string(&("APP0", "T_VIEW", "VIEW", 2u64)).unwrap())
            })
            .expect("ALTER TABLE must bind its dependent view");
        assert_eq!(dependent.status, computed("VALID".to_owned()));
        assert!(matches!(
            dependent.source_hash,
            FieldStatus::Computed { .. }
        ));
        assert!(matches!(
            dependent.dependency_hash,
            FieldStatus::Computed { .. }
        ));
        preview.revalidate(context).await.unwrap();
        let grants = ExecGrantStore::new();
        let raw = grants.issue(
            preview.material.clone(),
            binding.clone(),
            OperatingLevel::Ddl,
            Duration::from_secs(60),
        );
        let token = sign_execute_grant_reference(
            &raw,
            &binding,
            Some("test"),
            OperatingLevel::Ddl,
            &preview.material,
        );

        // Root identity/status/DDL time, source and edges stay unchanged.
        conn.dependent_rows.lock().unwrap()[1] = object_row("T_VIEW", "VIEW", 2, "INVALID");
        assert_eq!(
            preview.revalidate(context).await.unwrap_err().error_class,
            ErrorClass::RepreviewRequired
        );
        let current = BoundImpact::capture(context, sql, "envelope", &[], None, None, None)
            .await
            .unwrap();
        let consume = |material: &GrantMaterial| {
            let reference =
                verify_execute_grant_reference(&token, &binding, Some("test"), OperatingLevel::Ddl)
                    .unwrap();
            grants
                .consume(&reference.raw_id, material, &binding, OperatingLevel::Ddl)
                .map_err(|error| {
                    confirmation_grant_error(error, "oracle_preview_sql", "preview again")
                })
        };
        assert_eq!(
            consume(&current.material).unwrap_err().error_class,
            ErrorClass::RepreviewRequired
        );
        conn.dependent_rows.lock().unwrap()[1] = object_row("T_VIEW", "VIEW", 2, "VALID");
        preview.revalidate(context).await.unwrap();
        consume(&preview.material).expect("stale fact rejection must leave the grant unconsumed");
    });
}

#[test]
fn trigger_status_drift_changes_decisive_digest_with_unchanged_source() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        let binding = ExecGrantBinding::new("s", "l", "p", 1);
        let scoped = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let context = context(&cx, &conn, &binding, &scoped, &quarantine);
        let sql = "UPDATE APP0.T SET X=1 WHERE ID=2";
        let source_binds = [
            OracleBind::String("APP".into()),
            OracleBind::String("TRG0".into()),
            OracleBind::String("TRIGGER".into()),
            OracleBind::I64(4097),
        ];
        let source_before =
            run_catalog_query(&cx, &conn, CatalogQueryId::ClosureSource, &source_binds)
                .await
                .unwrap();
        let preview = BoundImpact::capture(context, sql, "envelope", &[], None, None, None)
            .await
            .unwrap();
        preview.revalidate(context).await.unwrap();

        conn.trigger_enabled.store(true, Ordering::Relaxed);
        let source_after =
            run_catalog_query(&cx, &conn, CatalogQueryId::ClosureSource, &source_binds)
                .await
                .unwrap();
        assert_eq!(source_before, source_after);
        let current = BoundImpact::capture(context, sql, "envelope", &[], None, None, None)
            .await
            .unwrap();
        assert_ne!(
            preview.material.decisive_digest,
            current.material.decisive_digest
        );
        assert_eq!(
            preview.revalidate(context).await.unwrap_err().error_class,
            ErrorClass::RepreviewRequired
        );
    });
}

#[test]
fn revalidate_runs_before_consume_and_before_execute() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        let binding = ExecGrantBinding::new("s", "l", "p", 1);
        let scoped = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let context = context(&cx, &conn, &binding, &scoped, &quarantine);
        let sql = "UPDATE APP0.T SET X=1 WHERE ID=2";
        let preview = BoundImpact::capture(context, sql, "envelope", &[], None, None, None)
            .await
            .unwrap();
        let grants = ExecGrantStore::new();
        let token = grants.issue(
            preview.material.clone(),
            binding.clone(),
            OperatingLevel::ReadWrite,
            Duration::from_secs(60),
        );
        conn.source_epoch.store(1, Ordering::Relaxed);
        let changed = BoundImpact::capture(context, sql, "envelope", &[], None, None, None)
            .await
            .unwrap();
        assert_eq!(
            grants.consume(
                &token,
                &changed.material,
                &binding,
                OperatingLevel::ReadWrite
            ),
            Err(ExecGrantError::DecisiveMismatch)
        );
        conn.source_epoch.store(0, Ordering::Relaxed);
        let before_consume = BoundImpact::capture(context, sql, "envelope", &[], None, None, None)
            .await
            .unwrap();
        grants
            .consume(
                &token,
                &before_consume.material,
                &binding,
                OperatingLevel::ReadWrite,
            )
            .unwrap();
        conn.schema_epoch.store(1, Ordering::Relaxed);
        assert_eq!(
            before_consume
                .revalidate(context)
                .await
                .unwrap_err()
                .error_class,
            ErrorClass::RepreviewRequired
        );
    });
}

#[test]
fn revalidate_bind_value_changed_refused() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        let binding = ExecGrantBinding::new("s", "l", "p", 1);
        let scoped = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let context = context(&cx, &conn, &binding, &scoped, &quarantine);
        let sql = "UPDATE APP0.T SET X=:1 WHERE ID=2";
        let preview = BoundImpact::capture(
            context,
            sql,
            "same-envelope-for-isolated-bind-check",
            &[OracleBind::I64(1)],
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let changed = BoundImpact::capture(
            context,
            sql,
            "same-envelope-for-isolated-bind-check",
            &[OracleBind::I64(2)],
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let grants = ExecGrantStore::new();
        let token = grants.issue(
            preview.material.clone(),
            binding.clone(),
            OperatingLevel::ReadWrite,
            Duration::from_secs(60),
        );
        assert_eq!(
            grants.consume(
                &token,
                &changed.material,
                &binding,
                OperatingLevel::ReadWrite
            ),
            Err(ExecGrantError::DecisiveMismatch)
        );
        grants
            .consume(
                &token,
                &preview.material,
                &binding,
                OperatingLevel::ReadWrite,
            )
            .unwrap();
    });
}

#[derive(Clone)]
struct LogCapture(Arc<SyncMutex<Vec<u8>>>);
impl std::io::Write for LogCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct SharedAudit(Arc<oraclemcp_audit::MemoryAuditSink>);
impl oraclemcp_audit::AuditSink for SharedAudit {
    fn append(
        &self,
        record: &oraclemcp_audit::AuditRecord,
    ) -> Result<(), oraclemcp_audit::AuditError> {
        oraclemcp_audit::AuditSink::append(self.0.as_ref(), record)
    }
    fn flush(&self) -> Result<(), oraclemcp_audit::AuditError> {
        Ok(())
    }
}

fn captured_audit(
    canary: &'static str,
) -> (oraclemcp_audit::AuditRecord, String, String, GrantMaterial) {
    let records = Arc::new(oraclemcp_audit::MemoryAuditSink::new());
    let sink = records.clone();
    let logs = LogCapture(Arc::new(SyncMutex::new(Vec::new())));
    let log_reader = logs.0.clone();
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || logs.clone())
        .finish();
    let (debug, material) = tracing::subscriber::with_default(subscriber, || {
        run_with_cx(|cx| async move {
            let conn = FactConnection::default();
            let binding = ExecGrantBinding::new("s", "l", "p", 1);
            let scoped = ScopedGrantStore::new();
            let quarantine = SyncMutex::new(None);
            let context = context(&cx, &conn, &binding, &scoped, &quarantine);
            let sql = "UPDATE APP0.T SET X=:1 WHERE ID=:2";
            let binds = [OracleBind::String(canary.into()), OracleBind::I64(7)];
            let envelope = action_envelope_material(ActionEnvelopeInput {
                sql,
                binds: &binds,
                kind: ActionKind::ExecuteDml,
                commit: true,
                hold: false,
                capture_dbms_output: false,
                max_lines: None,
                max_chars: None,
                timeout_seconds: None,
                scoped_grant: None,
            });
            let captured = BoundImpact::capture(context, sql, &envelope, &binds, None, None, None)
                .await
                .unwrap();
            let grants = ExecGrantStore::new();
            grants.issue(
                captured.material.clone(),
                binding.clone(),
                OperatingLevel::ReadWrite,
                Duration::from_secs(60),
            );
            captured.revalidate(context).await.unwrap();
            let key = oraclemcp_audit::SigningKey::new("impact-test", vec![7; 32]).unwrap();
            let auditor = Auditor::new(Box::new(SharedAudit(sink)), key);
            let subject = AuditSubject::new("test", "subject");
            let impact = captured
                .audit_binding(oraclemcp_audit::AuditRevalidationStage::BeforeExecute)
                .unwrap();
            append_audit(
                AuditEntryCtx {
                    auditor: Some(&auditor),
                    subject: &subject,
                    db_evidence: None,
                    impact: Some(&impact),
                },
                "oracle_execute",
                sql,
                "GUARDED",
                None,
                AuditOutcome::Pending,
            )
            .unwrap();
            (format!("{grants:?}"), captured.material)
        })
    });
    let log_text = String::from_utf8(log_reader.lock().unwrap().clone()).unwrap();
    (records.records()[0].clone(), debug, log_text, material)
}

#[test]
fn bind_values_absent_from_exec_grant_audit_logs() {
    const CANARY: &str = "synthetic-bind-canary-c90a7df8";
    let (record, debug, logs, material) = captured_audit(CANARY);
    for text in [
        serde_json::to_string(&record).unwrap(),
        format!("{record:?}"),
        debug,
        logs,
        format!("{material:?}"),
    ] {
        assert!(!text.contains(CANARY), "raw bind escaped digest custody");
    }
}

#[test]
fn audit_records_statement_and_decisive_digest() {
    let (record, _, _, material) = captured_audit("audit-fixture-bind");
    assert_eq!(
        record.statement_digest.as_deref(),
        Some(oraclemcp_guard::sql_digest("UPDATE APP0.T SET X=:1 WHERE ID=:2").as_str())
    );
    assert_eq!(
        record.decisive_digest,
        Some(format!("sha256:{}", hex_digest(&material.decisive_digest)))
    );
    assert_eq!(
        record.revalidated_at,
        Some(oraclemcp_audit::AuditRevalidationStage::BeforeExecute)
    );
    let key = oraclemcp_audit::SigningKey::new("impact-test", vec![7; 32]).unwrap();
    assert!(record.hash_is_valid());
    assert!(record.signature_is_valid(&key));
    let mut edited = record.clone();
    edited.statement_digest = None;
    assert!(!edited.hash_is_valid());
    let mut edited = record.clone();
    edited.decisive_digest = None;
    assert!(!edited.hash_is_valid());
    let mut edited = record;
    edited.revalidated_at = Some(oraclemcp_audit::AuditRevalidationStage::BeforeConsume);
    assert!(!edited.hash_is_valid());
}

#[cfg(feature = "plsql-intelligence")]
async fn live_fixture(cx: Cx, case: u8) -> Result<(), String> {
    use oraclemcp_db::{OracleConnectOptions, RustOracleConnection};
    let options = OracleConnectOptions {
        connect_string: std::env::var("ORACLEMCP_TEST_DSN").map_err(|_| "live DSN absent")?,
        username: Some(std::env::var("ORACLEMCP_TEST_USER").map_err(|_| "live user absent")?),
        password: Some(
            std::env::var("ORACLEMCP_TEST_PASSWORD").map_err(|_| "live password absent")?,
        ),
        call_timeout: Some(Duration::from_secs(20)),
        ..Default::default()
    };
    if options.connect_string != "localhost:1523/FREEPDB1" {
        return Err("impact-grant fixture requires local FREE23".into());
    }
    let conn = RustOracleConnection::connect(&cx, options)
        .await
        .map_err(|e| e.to_string())?;
    let owner = conn
        .describe(&cx)
        .await
        .map_err(|e| e.to_string())?
        .current_schema
        .ok_or("schema absent")?;
    let id = oraclemcp_db::PlanStatementId::generate().map_err(|e| e.to_string())?;
    let suffix = id.as_str()[5..13].to_ascii_uppercase();
    let table = format!("OMCPG_{suffix}_T");
    let view = format!("OMCPG_{suffix}_V");
    let source_view = format!("OMCPG_{suffix}_P");
    let trigger = format!("OMCPG_{suffix}_G");
    let qualify = |name: &str| format!("\"{owner}\".\"{name}\"");
    let sql = |statement: String| {
        let conn = &conn;
        let cx = &cx;
        async move {
            conn.execute(cx, &statement, &[])
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    };
    let mut created = Vec::new();
    let result =
        async {
            sql(format!(
                "CREATE TABLE {} (ID NUMBER PRIMARY KEY, N NUMBER)",
                qualify(&table)
            ))
            .await?;
            created.push(("TABLE", table.clone()));
            sql(format!("INSERT INTO {} VALUES (1, 10)", qualify(&table))).await?;
            conn.commit(&cx).await.map_err(|e| e.to_string())?;
            let candidate = if case == 2 {
                sql(format!(
                    "CREATE VIEW {} AS SELECT /* source v1 */ 1 N FROM SYS.DUAL",
                    qualify(&source_view),
                ))
                .await?;
                created.push(("VIEW", source_view.clone()));
                format!("ALTER VIEW {} COMPILE", qualify(&source_view))
            } else {
                if case == 1 {
                    sql(format!(
                        "CREATE VIEW {} AS SELECT N FROM {}",
                        qualify(&view),
                        qualify(&table)
                    ))
                    .await?;
                    created.push(("VIEW", view.clone()));
                    sql(format!("CREATE VIEW {} AS SELECT N FROM {}", qualify(&source_view), qualify(&view))).await?;
                    created.push(("VIEW", source_view.clone()));
                    format!("ALTER VIEW {} COMPILE", qualify(&view))
                } else {
                    format!("UPDATE {} SET N=:1 WHERE ID=:2", qualify(&table))
                }
            };
            let binding =
                ExecGrantBinding::new("native-impact-session", "native-impact-lane", "fixture", 1);
            let scoped = ScopedGrantStore::new();
            let quarantine = SyncMutex::new(None);
            let context = FactProbeContext {
                cx: &cx,
                conn: &conn,
                binding: &binding,
                generations: ImpactGenerations {
                    profile: 1,
                    lane: 1,
                },
                policy: None,
                policy_provider: None,
                current_schema: Some(&owner),
                quarantine: &quarantine,
                scoped_grants: &scoped,
                active_profile: Some("native-impact"),
                is_preview: false,
                dependency_budget: DEFAULT_REQUEST_TIMEOUT,
                require_impact: false,
                named_target: None,
                advisory: None,
            };
            let binds = if case != 3 {
                Vec::new()
            } else {
                vec![OracleBind::I64(11), OracleBind::I64(1)]
            };
            let level = if case != 3 {
                OperatingLevel::Ddl
            } else {
                OperatingLevel::ReadWrite
            };
            let capture = || {
                BoundImpact::capture(
                    context,
                    &candidate,
                    "native-approved-envelope",
                    &binds,
                    None,
                    None,
                    None,
                )
            };
            let mut preview = capture().await.map_err(|e| e.message)?;
            let scn = || async {
                let rows = run_catalog_query(&cx, &conn, CatalogQueryId::CurrentScn, &[])
                    .await
                    .map_err(|e| e.to_string())?;
                rows.first()
                    .and_then(|row| row.parse_i64("OBSERVED_SCN"))
                    .ok_or("native SCN absent".to_owned())
            };
            let scn_before = scn().await?;
            sql(format!("INSERT INTO {} VALUES (2, 20)", qualify(&table))).await?;
            conn.commit(&cx).await.map_err(|e| e.to_string())?;
            let scn_after = scn().await?;
            if scn_after <= scn_before {
                return Err("native SCN did not advance".into());
            }
            preview.revalidate(context).await.map_err(|e| e.message)?;
            if !matches!(
                preview.binding.decisive.objects,
                FieldStatus::Computed { .. }
            ) {
                return Err("native root facts were not computed".into());
            }
            let grants = ExecGrantStore::new();
            let issue = |material: &GrantMaterial| {
                let raw = grants.issue(material.clone(), binding.clone(), level, Duration::from_secs(60));
                sign_execute_grant_reference(&raw, &binding, Some("native-impact"), level, material)
            };
            let mut confirm = issue(&preview.material);
            if case == 1 {
                sql(format!(
                    "CREATE OR REPLACE VIEW {} AS SELECT N+1 N FROM {}",
                    qualify(&source_view),
                    qualify(&view)
                ))
                .await?;
            } else if case == 2 {
                // Read the complete real source/dependency snapshot before the
                // timing window: that bounded query can take seconds on FREE23.
                // Replacing identical v1 source only refreshes root metadata;
                // refresh that metadata from Oracle before signing the grant.
                let mut closure = probe_dependents_transitive(
                    &cx, &conn, &[DependentObject {
                        owner: owner.clone(), name: source_view.clone(), object_type: "VIEW".into(),
                    }], DepCaps::default(),
                ).await.map_err(|e| e.to_string())?;
                let rehash = |closure: &mut oraclemcp_db::DependentsClosure| {
                    use sha2::{Digest, Sha256};
                    closure.dependency_hash = [0; 32];
                    let mut hash = Sha256::new();
                    hash.update(b"omcp/dependents-closure/v1\0");
                    hash.update(serde_json::to_vec(closure).expect("live closure serialization"));
                    closure.dependency_hash = hash.finalize().into();
                };
                let original_hash = closure.dependency_hash;
                rehash(&mut closure);
                assert_eq!(closure.dependency_hash, original_hash, "fixture canonical encoding must match the production collector");
                let metadata = || async {
                    let rows = run_catalog_query(
                        &cx,
                        &conn,
                        CatalogQueryId::ClosureMemberObject,
                        &[
                            OracleBind::String(owner.clone()),
                            OracleBind::String(source_view.clone()),
                            OracleBind::String("VIEW".into()),
                            OracleBind::I64(2),
                        ],
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                    if rows.len() != 1 { return Err("native metadata not unique".to_owned()); }
                    Ok(rows.into_iter().next().unwrap())
                };
                let mut same_second = false;
                for attempt in 0..8 {
                    // This dedicated fixture runtime has no I/O in flight here.
                    // Align to the local lab's wall second without advancing its
                    // async clock or substituting either Oracle dictionary date.
                    let fraction = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_err(|e| e.to_string())?
                        .subsec_millis();
                    std::thread::sleep(Duration::from_millis(u64::from(1020 - fraction)));
                    let measured = std::time::Instant::now();
                    sql(format!(
                        "BEGIN EXECUTE IMMEDIATE 'CREATE OR REPLACE VIEW {} AS SELECT /* source v1 */ 1 N FROM SYS.DUAL'; END;",
                        qualify(&source_view),
                    ))
                    .await?;
                    let root_metadata = metadata().await?;
                    let probe_elapsed = measured.elapsed();
                    let before = root_metadata.text("last_ddl_time").ok_or("native timestamp absent")?.to_owned();
                    let root_node = closure
                        .roots
                        .iter_mut()
                        .find(|node| node.object.name == source_view)
                        .ok_or("native root absent")?;
                    let object_id = root_metadata.text("object_id").and_then(|s| s.parse().ok());
                    let status = root_metadata.text("status").map(str::to_owned);
                    assert_eq!(root_node.object_id, object_id);
                    assert_eq!(root_node.status, status);
                    root_node.last_ddl_time = Some(before.clone());
                    rehash(&mut closure);
                    let FieldStatus::Computed { value: previous } =
                        &preview.binding.decisive.objects
                    else {
                        return Err("native object component unavailable".into());
                    };
                    let trigger_hash = previous
                        .first()
                        .ok_or("native object component empty")?
                        .trigger_hash
                        .clone();
                    let mut objects = dependency_object_facts(&closure);
                    for object in &mut objects {
                        object.trigger_hash = trigger_hash.clone();
                    }
                    preview.binding.decisive.objects = computed(objects);
                    preview.material = GrantMaterial::new(&candidate, &preview.binding)
                        .map_err(|e| e.to_string())?;
                    confirm = issue(&preview.material);
                    sql(format!(
                        "BEGIN EXECUTE IMMEDIATE 'CREATE OR REPLACE VIEW {} AS SELECT /* source v2 */ 1 N FROM SYS.DUAL'; END;",
                        qualify(&source_view),
                    ))
                    .await?;
                    let after = metadata().await?.text("last_ddl_time").ok_or("native timestamp absent")?.to_owned();
                    tracing::info!(
                        "native source attempt {}: same_last_ddl_time={}, before={}, after={}, object_probe_queries={}, probe_elapsed={:?}, total_elapsed={:?}",
                        attempt + 1,
                        before == after,
                        before,
                        after,
                        closure.query_count(),
                        probe_elapsed,
                        measured.elapsed(),
                    );
                    if before == after {
                        same_second = true;
                        break;
                    }
                    if attempt == 7 {
                        return Err(
                            "could not establish same LAST_DDL_TIME premise in eight attempts"
                                .into(),
                        );
                    }
                }
                assert!(same_second);
            } else {
                sql(format!(
                    "CREATE TRIGGER {} BEFORE UPDATE ON {} FOR EACH ROW BEGIN NULL; END;",
                    qualify(&trigger),
                    qualify(&table)
                ))
                .await?;
                created.push(("TRIGGER", trigger.clone()));
            }
            let current = capture().await.map_err(|e| e.message)?;
            if case == 2 {
                let (
                    FieldStatus::Computed { value: before },
                    FieldStatus::Computed { value: after },
                ) = (
                    &preview.binding.decisive.objects,
                    &current.binding.decisive.objects,
                )
                else {
                    return Err("native source comparison lacks object facts".into());
                };
                if before.len() != after.len() {
                    return Err("native source control changed object membership".into());
                }
                for (old, new) in before.iter().zip(after) {
                    if old.identity != new.identity
                        || old.status != new.status
                        || old.trigger_hash != new.trigger_hash
                    {
                        return Err("native source control changed non-source object facts".into());
                    }
                }
                let source = |objects: &[oraclemcp_guard::ObjectFact]| {
                    objects.iter().find_map(|object| {
                        if let (
                            FieldStatus::Computed { value: identity },
                            FieldStatus::Computed { value: hash },
                        ) = (&object.identity, &object.source_hash)
                            && identity.contains(&source_view)
                        {
                            Some(*hash)
                        } else {
                            None
                        }
                    })
                };
                let old = source(before).ok_or("native original source hash unavailable")?;
                let new = source(after).ok_or("native changed source hash unavailable")?;
                if old == new {
                    return Err("native source content hash did not change".into());
                }
                let mut old_rest = preview.binding.clone();
                old_rest.decisive.objects = FieldStatus::not_wired();
                let mut new_rest = current.binding.clone();
                new_rest.decisive.objects = FieldStatus::not_wired();
                if old_rest.decisive_digest().map_err(|e| e.to_string())?
                    != new_rest.decisive_digest().map_err(|e| e.to_string())?
                {
                    return Err("native source control changed non-object decisive facts".into());
                }
            }
            let raw = verify_execute_grant_reference(&confirm, &binding, Some("native-impact"), level)
                .ok_or("native grant signature")?;
            let failure = grants.consume(&raw.raw_id, &current.material, &binding, level)
                .map_err(|error| confirmation_grant_error(error, "oracle_preview_sql", "preview again"))
                .expect_err("native catalog drift must refuse before consuming the grant");
            if failure.error_class != ErrorClass::RepreviewRequired {
                return Err(format!(
                    "native drift had wrong typed refusal: {:?}",
                    failure.error_class
                ));
            }
            let raw =
                verify_execute_grant_reference(&confirm, &binding, Some("native-impact"), level)
                    .ok_or("native grant signature")?;
            grants
                .consume(&raw.raw_id, &preview.material, &binding, level)
                .map_err(|e| format!("stale-fact refusal burned token: {e:?}"))?;
            assert!(
                current
                    .query_count
                    .is_some_and(|count| count <= current.probe.query_bound())
            );
            Ok(())
        }
        .await;
    let mut cleanup = Ok(());
    for (kind, name) in created.into_iter().rev() {
        if let Err(error) = sql(format!("DROP {kind} {}", qualify(&name))).await {
            cleanup = Err(error);
        }
    }
    let closed = conn.close(&cx).await.map_err(|e| e.to_string());
    result?;
    cleanup?;
    closed
}

#[cfg(feature = "plsql-intelligence")]
fn run_native_case(case: u8) {
    // This fixture exercises the real native catalog and signed-grant kernel,
    // not mailbox admission. Its bounded multi-step setup has a separate
    // deadline from any individual production request.
    let reactor = asupersync::runtime::reactor::create_reactor().expect("native reactor");
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(reactor)
        .build()
        .expect("native impact runtime");
    let result = runtime.block_on(async {
        let cx = Cx::current().expect("native fixture Cx");
        asupersync::time::timeout(cx.now(), Duration::from_secs(120), live_fixture(cx, case)).await
    });
    result
        .expect("native fixture exceeded 120 seconds")
        .expect("native impact revalidation");
}

#[cfg(feature = "plsql-intelligence")]
#[test]
#[ignore = "requires administrative access to local FREE23"]
fn revalidate_live_dependent_altered_repreview_required() {
    run_native_case(1);
}
#[cfg(feature = "plsql-intelligence")]
#[test]
#[ignore = "requires administrative access to local FREE23"]
fn revalidate_live_source_change_same_last_ddl_time_invalidates() {
    run_native_case(2);
}
#[cfg(feature = "plsql-intelligence")]
#[test]
#[ignore = "requires administrative access to local FREE23"]
fn revalidate_live_trigger_added_repreview_required() {
    run_native_case(3);
}

#[test]
fn revalidate_policy_provider_changed_refused() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        let binding = ExecGrantBinding::new("s", "l", "p", 1);
        let scoped = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let provider = SyncMutex::new(None);
        let context = FactProbeContext {
            policy_provider: Some(&provider),
            ..context(&cx, &conn, &binding, &scoped, &quarantine)
        };
        let captured = BoundImpact::capture(
            context,
            "UPDATE APP0.T SET X=1 WHERE ID=2",
            "envelope",
            &[],
            None,
            None,
            None,
        )
        .await
        .unwrap();
        captured.revalidate(context).await.unwrap();
        *provider.lock().unwrap() = Some(SqlPolicyConfig {
            version: 1,
            rules: Vec::new(),
        });
        assert_eq!(
            captured.revalidate(context).await.unwrap_err().error_class,
            ErrorClass::RepreviewRequired
        );
    });
}

#[test]
fn signed_impact_cannot_alias_another_store_material() {
    let binding = ExecGrantBinding::new("same-session", "same-lane", "same-subject", 1);
    let sql = "UPDATE APP.T SET N=:1 WHERE ID=1";
    let facts_a = super::super::tests::unit_approval_binding(
        sql,
        ImpactGenerations {
            profile: 1,
            lane: 1,
        },
    );
    let material_a = GrantMaterial::new(sql, &facts_a).unwrap();
    let mut optional_drift = facts_a.clone();
    optional_drift.decisive.db_identity = computed(oraclemcp_guard::impact_binding::DbIdentity {
        dbid: 3,
        con_uid: 4,
    });
    let different_sql = "UPDATE APP.T SET N=:2 WHERE ID=1";
    for (facts_b, statement_b) in [(optional_drift, sql), (facts_a.clone(), different_sql)] {
        let material_b = GrantMaterial::new(statement_b, &facts_b).unwrap();
        let matrix = DecisiveMatrixContext {
            dml_rows_supported: true,
            has_ddl_event: false,
            ..Default::default()
        };
        let approval_a =
            DecisiveApproval::check(&material_a, &facts_a, &ActionKind::ExecuteDml, matrix)
                .unwrap();
        let approval_b =
            DecisiveApproval::check(&material_b, &facts_b, &ActionKind::ExecuteDml, matrix)
                .unwrap();
        let grants_a = ExecGrantStore::new();
        let grants_b = ExecGrantStore::new();
        let token_a = issue_confirmation_grant(
            &grants_a,
            &binding,
            Some("same-profile"),
            &approval_a,
            OperatingLevel::ReadWrite,
        );
        let token_b = issue_confirmation_grant(
            &grants_b,
            &binding,
            Some("same-profile"),
            &approval_b,
            OperatingLevel::ReadWrite,
        );
        let raw_a = verify_execute_grant_reference(
            &token_a,
            &binding,
            Some("same-profile"),
            OperatingLevel::ReadWrite,
        )
        .unwrap();
        let raw_b = verify_execute_grant_reference(
            &token_b,
            &binding,
            Some("same-profile"),
            OperatingLevel::ReadWrite,
        )
        .unwrap();
        assert_eq!(
            raw_a.raw_id, raw_b.raw_id,
            "independent stores restart their counters"
        );
        let consume = |token, approval: &DecisiveApproval<'_>| {
            consume_confirmation_grant(ConfirmationGrantRequest {
                approval,
                required_level: OperatingLevel::ReadWrite,
                active_profile: Some("same-profile"),
                grants: &grants_b,
                binding: &binding,
                confirm: Some(token),
                challenge_message: "approval required",
                suggested_tool: "oracle_preview_sql",
                next_step: "preview again",
            })
        };
        assert_eq!(
            consume(&token_a, &approval_b).unwrap_err().error_class,
            ErrorClass::RepreviewRequired
        );
        consume(&token_b, &approval_b)
            .expect("foreign impact must not burn the legitimate store's token");
        grants_a
            .consume(
                &raw_a.raw_id,
                &material_a,
                &binding,
                OperatingLevel::ReadWrite,
            )
            .unwrap();
    }
}

#[test]
fn unqualified_fact_target_uses_fresh_current_schema() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        let identity = ExecGrantBinding::new("s", "l", "p", 1);
        let scoped = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let context = FactProbeContext {
            current_schema: Some("STALE_CACHED_SCHEMA"),
            ..context(&cx, &conn, &identity, &scoped, &quarantine)
        };
        BoundImpact::capture(
            context,
            "UPDATE T SET X=1 WHERE ID=2",
            "envelope",
            &[],
            None,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(
            conn.dependency_owner.lock().unwrap().as_deref(),
            Some("APP0")
        );
    });
}

#[test]
fn unreadable_trigger_source_does_not_hide_known_catalog_drift() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        conn.source_unreadable.store(true, Ordering::Relaxed);
        let identity = ExecGrantBinding::new("s", "l", "p", 1);
        let scoped = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let context = context(&cx, &conn, &identity, &scoped, &quarantine);
        let sql = "UPDATE APP0.T SET X=1 WHERE ID=2";
        let preview = BoundImpact::capture(context, sql, "envelope", &[], None, None, None)
            .await
            .unwrap();
        let FieldStatus::Computed { value: objects } = &preview.binding.decisive.objects else {
            panic!("object facts");
        };
        assert!(
            objects
                .iter()
                .all(|object| matches!(object.trigger_hash, FieldStatus::Estimated { .. })),
            "partial source visibility must not claim an exact trigger fingerprint"
        );
        let grants = ExecGrantStore::new();
        let token = grants.issue(
            preview.material.clone(),
            identity.clone(),
            OperatingLevel::ReadWrite,
            Duration::from_secs(60),
        );
        conn.trigger_count.store(2, Ordering::Relaxed);
        let current = BoundImpact::capture(context, sql, "envelope", &[], None, None, None)
            .await
            .unwrap();
        assert_eq!(
            grants.consume(
                &token,
                &current.material,
                &identity,
                OperatingLevel::ReadWrite
            ),
            Err(ExecGrantError::DecisiveMismatch)
        );
        grants
            .consume(
                &token,
                &preview.material,
                &identity,
                OperatingLevel::ReadWrite,
            )
            .unwrap();
    });
}

#[test]
fn revalidate_profile_and_lane_generations_independently() {
    run_with_cx(|cx| async move {
        let conn = FactConnection::default();
        let identity = ExecGrantBinding::new("s", "l", "p", 1);
        let scoped = ScopedGrantStore::new();
        let quarantine = SyncMutex::new(None);
        let initial = context(&cx, &conn, &identity, &scoped, &quarantine);
        let captured = BoundImpact::capture(
            initial,
            "UPDATE APP0.T SET X=1 WHERE ID=2",
            "envelope",
            &[],
            None,
            None,
            None,
        )
        .await
        .unwrap();
        for generations in [
            ImpactGenerations {
                profile: 2,
                lane: 1,
            },
            ImpactGenerations {
                profile: 1,
                lane: 2,
            },
        ] {
            let changed = FactProbeContext {
                generations,
                ..initial
            };
            assert_eq!(
                captured.revalidate(changed).await.unwrap_err().error_class,
                ErrorClass::RepreviewRequired
            );
        }
    });
}

#[test]
fn a_missing_impact_field_names_who_can_supply_it() {
    for (reason, helper) in [
        (UnavailableReason::NoPrivilege, "database administrator"),
        (
            UnavailableReason::UnresolvedDependency,
            "require_impact = false",
        ),
    ] {
        let impact = ImpactV1 {
            locks: FieldStatus::Unavailable { reason },
            ..Default::default()
        };
        let error = check_advisory_impact(true, &impact).unwrap_err();
        assert!(error.message.contains("impact field locks"), "{error:?}");
        assert!(
            error.next_steps.iter().any(|step| step.contains(helper)),
            "{error:?}"
        );
    }
}
