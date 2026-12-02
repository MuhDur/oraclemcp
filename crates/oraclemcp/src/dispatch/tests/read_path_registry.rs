//! Closed registry for every advertised SQL and privileged apply path.

use super::*;
use oraclemcp_db::{CatalogBindKind, ReadQueryProvenance};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ToolRoute {
    NoSql,
    CallerOrServerRead,
    ProfileRoutineRead,
    CatalogRead,
    TemporaryDml,
    PrivilegedApply,
    ProfileRoutineApply,
}

fn registered_route(name: &str) -> Option<ToolRoute> {
    use ToolRoute::{CallerOrServerRead as Read, CatalogRead, NoSql, PrivilegedApply as Apply};
    Some(match name {
        "oracle_list_profiles" | "oracle_switch_profile" | "switch_database" => NoSql,
        // These report connection metadata through ping/describe, not SQL.
        "oracle_connection_info" | "current_database" => NoSql,
        "oracle_set_session_level"
        | "enable_writes"
        | "disable_writes"
        | "oracle_request_grant" => Apply,
        "oracle_query"
        | "query"
        | "oracle_semantic_search"
        | "oracle_sample_rows"
        | "oracle_read_clob"
        | "get_clob" => ToolRoute::ProfileRoutineRead,
        "oracle_diff" | "oracle_explain_plan" => Read,
        // The preview executes guarded DML under a savepoint and rolls it
        // back; it does not issue a read query to the provenance connection.
        "oracle_preview_dml" => ToolRoute::TemporaryDml,
        "oracle_preview_sql" | "preview_sql" | "oracle_execute" | "execute_approved"
        | "deploy_ddl" => ToolRoute::ProfileRoutineApply,
        "oracle_compile_object"
        | "compile_object"
        | "compile_with_warnings"
        | "oracle_create_or_replace"
        | "oracle_change_request"
        | "create_or_replace"
        | "oracle_patch_source"
        | "patch_package"
        | "patch_view"
        | "read_patch_preview" => Apply,
        "synthetic_write_without_apply_gate" => Apply,
        "oracle_checkpoint" | "oracle_undo_to" => NoSql,
        "oracle_list_schemas"
        | "list_schemas"
        | "oracle_schema_inspect"
        | "list_objects"
        | "get_schema"
        | "oracle_search_objects"
        | "oracle_orient"
        | "oracle_describe"
        | "describe_table"
        | "oracle_describe_index"
        | "describe_index"
        | "oracle_describe_trigger"
        | "describe_trigger"
        | "oracle_describe_view"
        | "describe_view"
        | "oracle_get_ddl"
        | "get_ddl"
        | "oracle_get_source"
        | "get_object_source"
        | "oracle_compile_errors"
        | "get_errors"
        | "oracle_search_source"
        | "oracle_plscope_inspect"
        | "oracle_top_queries"
        | "oracle_plan_timeline"
        | "oracle_db_health" => CatalogRead,
        "oracle_plsql_parse"
        | "oracle_plsql_analyze"
        | "oracle_plsql_what_breaks"
        | "oracle_plsql_lineage"
        | "oracle_lineage"
        | "oracle_plsql_sast"
        | "oracle_plsql_doc" => NoSql,
        "oracle_plsql_live_snapshot" | "oracle_plsql_blast_radius" => CatalogRead,
        _ => return None,
    })
}

fn registry_accepts(name: &str, reclassified_at_apply: bool) -> Result<(), &'static str> {
    match registered_route(name) {
        None => Err("unregistered path"),
        Some(ToolRoute::PrivilegedApply | ToolRoute::ProfileRoutineApply)
            if !reclassified_at_apply =>
        {
            Err("privileged path has no apply-time reclassification")
        }
        Some(_) => Ok(()),
    }
}

fn validate_dispatched_provenance(
    route: Option<ToolRoute>,
    tagged_before: usize,
    untagged_before: usize,
    log: &ProvenanceLog,
) -> Result<(), &'static str> {
    if log.untagged.load(Ordering::SeqCst) > untagged_before {
        return Err("dispatch issued untagged SQL");
    }
    let route = route.ok_or("unregistered path")?;
    let tagged_after = log.tags.lock().expect("provenance log").len();
    if matches!(
        route,
        ToolRoute::CallerOrServerRead | ToolRoute::ProfileRoutineRead | ToolRoute::CatalogRead
    ) && tagged_after == tagged_before
    {
        return Err("DB read route issued no provenance-tagged query");
    }
    Ok(())
}

#[derive(Default)]
struct ProvenanceLog {
    tags: Mutex<Vec<ReadQueryProvenance>>,
    untagged: AtomicUsize,
}

struct ProvenanceCheckingConn(Arc<ProvenanceLog>);

#[async_trait::async_trait(?Send)]
impl OracleConnection for ProvenanceCheckingConn {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        OneRowMock.describe(cx).await
    }

    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.0.untagged.fetch_add(1, Ordering::SeqCst);
        OneRowMock.query_rows(cx, sql, binds).await
    }

    async fn query_rows_with_provenance(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
        provenance: ReadQueryProvenance,
        _serialize_opts: Option<&SerializeOptions>,
    ) -> Result<Vec<OracleRow>, DbError> {
        self.0.tags.lock().expect("provenance log").push(provenance);
        OneRowMock.query_rows(cx, sql, binds).await
    }

    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

fn catalog_binds(id: CatalogQueryId) -> Vec<OracleBind> {
    id.spec()
        .binds
        .0
        .iter()
        .map(|kind| match kind {
            CatalogBindKind::Text | CatalogBindKind::NullableText => {
                OracleBind::String("SYNTHETIC".to_owned())
            }
            CatalogBindKind::Integer | CatalogBindKind::NullableInteger => OracleBind::I64(1),
        })
        .collect()
}

#[test]
fn every_sql_path_goes_through_the_read_executor() {
    let advertised = crate::registry::tool_registry().tools;
    let runtime_names = crate::registry::tool_names();
    let registry_names = advertised
        .iter()
        .map(|tool| tool.name.as_str())
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(
        runtime_names
            .iter()
            .copied()
            .collect::<std::collections::HashSet<_>>(),
        registry_names,
        "tool_names and the runtime descriptor registry must describe the same surface"
    );
    let log = Arc::new(ProvenanceLog::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ProvenanceCheckingConn(Arc::clone(&log))),
        Some("dev".to_owned()),
        read_write_level(),
    );
    for name in runtime_names {
        let route = registered_route(name);
        assert!(
            route.is_some(),
            "runtime tool {name} has no route registration"
        );
        let tagged_before = log.tags.lock().expect("provenance log").len();
        let untagged_before = log.untagged.load(Ordering::SeqCst);

        // Exercise the real in-process dispatch path with the same synthetic,
        // schema-valid arguments used by the registry routing tests. A refusal
        // is acceptable, but a raw SQL call or a read route that never reaches
        // the provenance-aware connection is not.
        let result = dispatcher.dispatch(name, args_for(name));
        if name == "oracle_plan_timeline" {
            let error = result.expect_err("no license attestation must refuse plan history");
            assert_eq!(error.error_class, ErrorClass::PolicyDenied);
            assert_eq!(
                log.tags.lock().expect("provenance log").len(),
                tagged_before,
                "unlicensed plan history must refuse before catalog SQL"
            );
            assert_eq!(
                log.untagged.load(Ordering::SeqCst),
                untagged_before,
                "unlicensed plan history must not issue untagged SQL"
            );
            continue;
        }
        validate_dispatched_provenance(route, tagged_before, untagged_before, &log)
            .unwrap_or_else(|error| panic!("{name}: {error}; dispatch={result:?}"));
    }
    assert_eq!(log.untagged.load(Ordering::SeqCst), 0);
    assert!(!log.tags.lock().expect("provenance log").is_empty());
}

#[test]
fn unregistered_sql_path_fails_the_registry() {
    let log = Arc::new(ProvenanceLog::default());
    let conn = ProvenanceCheckingConn(Arc::clone(&log));
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    let untagged_before = log.untagged.load(Ordering::SeqCst);
    let tagged_before = log.tags.lock().expect("provenance log").len();
    runtime.block_on(async {
        let cx = Cx::current().expect("runtime installs a current Cx");
        // This is the planted regression route: it bypasses the executor and
        // reaches the instrumented connection with raw query_rows.
        conn.query_rows(&cx, "SELECT 1 FROM dual", &[])
            .await
            .expect("the raw mock connection records the planted untagged call");
    });
    assert_eq!(log.untagged.load(Ordering::SeqCst), untagged_before + 1);
    assert_eq!(
        validate_dispatched_provenance(
            registered_route("synthetic_unregistered_tool"),
            tagged_before,
            untagged_before,
            &log,
        ),
        Err("dispatch issued untagged SQL"),
        "the same registry audit used for runtime tools must reject the planted raw route"
    );
}

#[test]
fn every_catalog_query_id_is_registered() {
    let ids = CatalogQueryId::ALL;
    for (index, id) in ids.iter().enumerate() {
        assert!(
            !ids[..index].contains(id),
            "catalog query registry repeats {id:?}"
        );
    }
    assert!(ids.iter().all(|id| {
        let spec = id.spec();
        !spec.sql.is_empty() && spec.sql.starts_with("SELECT ")
    }));

    let log = Arc::new(ProvenanceLog::default());
    let conn = ProvenanceCheckingConn(Arc::clone(&log));
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    runtime.block_on(async {
        let cx = Cx::current().expect("runtime installs a current Cx");
        for id in ids {
            run_catalog_query(&cx, &conn, id, &catalog_binds(id))
                .await
                .unwrap_or_else(|error| panic!("{id:?}: {error}"));
        }
    });
    let tags = log.tags.lock().expect("provenance log");
    assert_eq!(tags.len(), ids.len());
    for (actual, id) in tags.iter().zip(ids) {
        assert_eq!(*actual, ReadQueryProvenance::Catalog(id));
    }
    assert_eq!(log.untagged.load(Ordering::SeqCst), 0);
}

#[test]
fn privileged_paths_reclassify_at_apply() {
    for name in [
        "oracle_execute",
        "oracle_compile_object",
        "oracle_create_or_replace",
        "oracle_patch_source",
        "oracle_set_session_level",
        "enable_writes",
        "disable_writes",
        "execute_approved",
        "deploy_ddl",
        "compile_object",
        "compile_with_warnings",
        "create_or_replace",
        "patch_package",
        "patch_view",
        "read_patch_preview",
    ] {
        let expected = if matches!(name, "oracle_execute" | "execute_approved" | "deploy_ddl") {
            ToolRoute::ProfileRoutineApply
        } else {
            ToolRoute::PrivilegedApply
        };
        assert_eq!(registered_route(name), Some(expected));
        assert!(registry_accepts(name, true).is_ok());
        assert!(registry_accepts(name, false).is_err());
        assert!(
            crate::registry::tool_names().contains(&name),
            "apply path {name} is absent from the advertised registry"
        );
    }
}

#[test]
fn synthetic_privileged_path_without_reclassification_fails() {
    assert_eq!(
        registry_accepts("synthetic_write_without_apply_gate", false),
        Err("privileged path has no apply-time reclassification")
    );
}

#[test]
fn served_custom_read_keeps_the_operators_declared_level_floor() {
    let defs = oraclemcp_core::parse_tools_file("[[tool]]\nname='app_guarded_scalar'\ndescription='Operator restricted read'\nsql='SELECT 1 FROM DUAL'\ndeclared_level='READ_WRITE'\n").unwrap();
    let loaded = oraclemcp_core::load_tools(
        &defs,
        &Classifier::engine_free_baseline(ClassifierConfig::new()),
        OperatingLevel::ReadWrite,
    )
    .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools(
        Box::new(ZeroCallOracleConnection {
            calls: Arc::clone(&calls),
        }),
        Some("dev".into()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        CustomToolCatalog::new(loaded),
        None,
    );
    let error = dispatcher
        .dispatch("app_guarded_scalar", json!({}))
        .unwrap_err();
    assert_eq!(error.error_class, ErrorClass::OperatingLevelTooLow);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

// Canonical filter projection exercised through the dispatcher catalog seam.
struct CanonicalSearchCatalog;

#[async_trait::async_trait(?Send)]
impl OracleConnection for CanonicalSearchCatalog {
    fn backend(&self) -> oraclemcp_db::OracleBackend {
        oraclemcp_db::OracleBackend::RustOracle
    }
    async fn close(&self, _: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _: &Cx) -> Result<oraclemcp_db::OracleConnectionInfo, DbError> {
        Ok(Default::default())
    }
    async fn query_rows(
        &self,
        _: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<oraclemcp_db::OracleRow>, DbError> {
        assert_eq!(
            sql,
            oraclemcp_db::CatalogQueryId::ListObjectsByTypes.spec().sql,
            "filtered searches must use the canonical multi-type query"
        );
        assert_eq!(binds[0], OracleBind::from("APP"));
        assert_eq!(binds[1], OracleBind::from("TABLE"));
        assert!(binds[2] == OracleBind::Null || binds[2] == OracleBind::from("VIEW"));
        Ok(vec![oraclemcp_db::OracleRow {
            columns: [
                ("OWNER", "APP"),
                ("OBJECT_NAME", "T"),
                ("OBJECT_TYPE", "TABLE"),
                ("STATUS", "VALID"),
            ]
            .into_iter()
            .map(|(name, value)| {
                (
                    name.into(),
                    oraclemcp_db::OracleCell::new("VARCHAR2", Some(value.into())),
                )
            })
            .collect(),
        }])
    }
    async fn execute(&self, _: &Cx, sql: &str, _: &[OracleBind]) -> Result<u64, DbError> {
        assert_eq!(sql, oraclemcp_guard::SET_TRANSACTION_READ_ONLY);
        Ok(0)
    }
    async fn commit(&self, _: &Cx) -> Result<(), DbError> {
        panic!("search cannot commit")
    }
    async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

#[test]
fn search_objects_deprecated_scalar_returns_only_the_canonical_filter_echo() {
    let dispatcher = OracleDispatcher::new(Box::new(CanonicalSearchCatalog));
    for (arguments, expected) in [
        (
            json!({"owner":"APP","detail_level":"names","object_type":"TABLE"}),
            json!(["TABLE"]),
        ),
        (
            json!({"owner":"APP","detail_level":"names","object_types":["TABLE","VIEW"]}),
            json!(["TABLE", "VIEW"]),
        ),
    ] {
        let result = dispatcher
            .dispatch("oracle_search_objects", arguments)
            .expect("canonical or deprecated search filter");
        assert_eq!(result["object_types"], expected);
        assert!(
            result.get("object_type").is_none(),
            "top-level filter echo must use only the canonical array"
        );
        assert_eq!(
            result["results"][0]["object_type"], "TABLE",
            "per-object identity is retained"
        );
    }
}
