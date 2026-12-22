use super::*;

mod neutral_names;

#[test]
fn custom_tool_write_through_private_synonym_checks_the_physical_table() {
    let source = |kind: &str, text: &str| MutationRoutineSource {
        use_context: MutationRoutineUse::CustomToolCall,
        owner: "APP".into(),
        name: "PKG".into(),
        object_type: kind.into(),
        member: (kind == "PACKAGE BODY").then(|| "W".into()),
        subprogram_id: (kind == "PACKAGE BODY").then_some(1),
        object_id: if kind == "PACKAGE BODY" { 2 } else { 1 },
        last_ddl_time: "2026-01-01T00:00:00".into(),
        compiler_settings: Default::default(),
        expression_columns: Default::default(),
        expression_storage_type: None,
        source: text.into(),
        source_sha256: digest(text.as_bytes()),
        source_line_count: 1,
    };
    let body = source(
        "PACKAGE BODY",
        "PACKAGE BODY PKG IS PROCEDURE W IS BEGIN UPDATE APP.NICK SET ID=1; END W; END PKG;",
    );
    let spec = source(
        "PACKAGE",
        "PACKAGE PKG AUTHID DEFINER IS PROCEDURE W; END PKG;",
    );
    let dependency = |name: &str, kind: &str, id| Dependency {
        from_owner: "APP".into(),
        from_name: "PKG".into(),
        from_type: "PACKAGE BODY".into(),
        owner: "APP".into(),
        name: name.into(),
        object_type: kind.into(),
        object_id: id,
        last_ddl_time: "2026-01-01T00:00:00".into(),
        dependency_type: "HARD".into(),
        synonym_chain: Vec::new(),
    };
    let mut alias = dependency("NICK", "SYNONYM", 77);
    alias.synonym_chain.push(("APP".into(), "FIRST".into(), 78));
    let sources = Sources {
        root: body.clone(),
        members: vec![body, spec],
        dependencies: vec![alias, dependency("FIRST", "TABLE", 78)],
        sql_columns: Default::default(),
        bodyless_specs: Vec::new(),
        synthetic: false,
    };
    let analysis = analyze_for_call(&sources, Some(&[])).unwrap();
    let writes = mutations(&sources, &analysis.run, &analysis.closure).unwrap();
    assert_eq!(writes.len(), 1);
    let target = &writes[0].target;
    assert_eq!(
        (
            target.owner.as_str(),
            target.name.as_str(),
            target.identity.object_id
        ),
        ("APP", "FIRST", 78)
    );
}

#[test]
fn generated_expression_identity_reaches_the_engine_effect_proof() {
    let text = r#""ID" + 1"#;
    let expression = MutationRoutineSource {
        use_context: MutationRoutineUse::ColumnExpression,
        owner: "APP".into(),
        name: "T".into(),
        object_type: "EXPRESSION".into(),
        member: Some("NEXT_ID".into()),
        subprogram_id: None,
        object_id: 42,
        last_ddl_time: "2026-01-01T00:00:00".into(),
        compiler_settings: BTreeMap::new(),
        expression_columns: BTreeMap::from([("ID".into(), "NUMBER".into())]),
        expression_storage_type: Some("TABLE".into()),
        source: text.into(),
        source_sha256: digest(text.as_bytes()),
        source_line_count: 0,
    };
    let root = expression_source(&expression).unwrap();
    let sources = Sources {
        members: vec![root.clone()],
        root,
        dependencies: Vec::new(),
        bodyless_specs: Vec::new(),
        sql_columns: Default::default(),
        synthetic: true,
    };
    let (run, closure) = analyze(&sources).expect("a bound numeric expression has a clean closure");
    assert!(closure.clean);
    let effects = crate::plsql_tools::PlsqlSideEffectOracle::from_analysis_run(&run)
        .routine_effects(&routine(&sources.root));
    assert_eq!(
        effects.iter().count(),
        0,
        "arithmetic has no routine effects"
    );
}

fn custom_output_engine_closure(source: &str) -> plsql_engine::InvocationClosureV1 {
    crate::plsql_tools::on_engine_stack(|| {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("output.sql"), source).unwrap();
        let run = plsql_engine::analyze_project(plsql_engine::AnalysisRequest {
            project_root: project.path().to_owned(),
            cache: plsql_engine::CacheConfig {
                enabled: false,
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        run.invocation_index
            .closure(&plsql_engine::InvocationShapeV1 {
                routine_id: "APP.PF".into(),
                ..Default::default()
            })
    })
    .unwrap()
}

#[test]
fn documented_package_members_have_their_advertised_effects() {
    use oraclemcp_guard::OperatingLevel;
    let docs = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/configuration.md"),
    )
    .unwrap();
    let section = docs
        .split_once("## Signed package tools in tools.d")
        .unwrap()
        .1
        .split("\n## ")
        .next()
        .unwrap();
    let block = |language| {
        section
            .split_once(language)
            .unwrap()
            .1
            .split_once("\n```")
            .unwrap()
            .0
    };
    let units: Vec<_> = block("```sql\n")
        .split("\n/")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    assert_eq!(units.len(), 2);
    let defs = oraclemcp_core::parse_tools_file(block("```toml\n")).unwrap();
    assert_eq!(defs.len(), 6);
    let expected = [
        RoutineEffect::ReadDb,
        RoutineEffect::Dml,
        RoutineEffect::Ddl,
        RoutineEffect::TxnControl,
        RoutineEffect::Autonomous,
        RoutineEffect::DynamicSql,
    ];
    for (def, effect) in defs.iter().zip(expected) {
        let r = def.routine.as_ref().unwrap();
        let member = |i: usize, object_type: &str| {
            let text = units[i].strip_prefix("CREATE OR REPLACE ").unwrap();
            MutationRoutineSource {
                use_context: MutationRoutineUse::CustomToolCall,
                owner: r.owner.clone(),
                name: r.package.clone(),
                object_type: object_type.into(),
                member: (i == 1).then(|| r.member.clone()),
                subprogram_id: (i == 1).then_some(r.subprogram_id),
                object_id: i as u64 + 1,
                last_ddl_time: "2026-01-01T00:00:00".into(),
                compiler_settings: Default::default(),
                expression_columns: Default::default(),
                expression_storage_type: None,
                source: text.into(),
                source_sha256: digest(text.as_bytes()),
                source_line_count: text.lines().count(),
            }
        };
        let root = member(1, "PACKAGE BODY");
        let dependency = Dependency {
            from_owner: r.owner.clone(),
            from_name: r.package.clone(),
            from_type: "PACKAGE BODY".into(),
            owner: r.owner.clone(),
            name: "ENTRIES".into(),
            object_type: "TABLE".into(),
            object_id: 3,
            last_ddl_time: root.last_ddl_time.clone(),
            dependency_type: "HARD".into(),
            synonym_chain: vec![],
        };
        let columns = plsql_engine::SqlColumnEvidence {
            default_owner: Some(r.owner.clone()),
            relations: BTreeMap::from([(
                r.owner.clone(),
                BTreeMap::from([(
                    "ENTRIES".into(),
                    plsql_engine::SqlRelationColumns {
                        visible: BTreeSet::from(["ID".into()]),
                        invisible: Default::default(),
                    },
                )]),
            )]),
        };
        let sources = Sources {
            root: root.clone(),
            members: vec![root, member(0, "PACKAGE")],
            dependencies: vec![dependency],
            sql_columns: columns,
            bodyless_specs: vec![],
            synthetic: false,
        };
        let actual = analyze_for_call(&sources, Some(&def.args)).and_then(|analysis| {
            let effects = crate::plsql_tools::map_engine_effects(&analysis.closure.effects);
            assert!(
                effects.iter().any(|e| e == effect),
                "{}: {effects:?}",
                def.name
            );
            package_effects_level(&effects)
        });
        let result = match effect {
            RoutineEffect::ReadDb => Ok(OperatingLevel::ReadOnly),
            RoutineEffect::Dml => Ok(OperatingLevel::ReadWrite),
            RoutineEffect::Ddl => Ok(OperatingLevel::Ddl),
            effect => Err(PackageProofFailure::RefusedEffect(effect)),
        };
        assert_eq!(actual, result, "{}", def.name);
    }
}

#[test]
fn custom_output_cursor_and_logging_source_effects_are_complete() {
    let mut failures = Vec::new();
    for source in [
        "CREATE FUNCTION APP.PF RETURN SYS_REFCURSOR IS C SYS_REFCURSOR; BEGIN OPEN C FOR SELECT 7 AS N FROM SYS.DUAL; RETURN C; END;",
        "CREATE PROCEDURE APP.PF IS BEGIN SYS.DBMS_OUTPUT.PUT_LINE('native output'); END;",
    ] {
        let proof = custom_output_engine_closure(source);
        if !proof.clean {
            failures.push(format!("{proof:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn custom_output_opaque_name_arguments_are_not_an_absence_proof() {
    for argument in ["APP.F", "APP.PKG.F"] {
        let proof = custom_output_engine_closure(&format!(
            "CREATE PROCEDURE APP.PF IS BEGIN SYS.DBMS_OUTPUT.PUT_LINE({argument}); END;"
        ));
        assert!(
            !proof.clean,
            "unresolved output argument {argument} was treated as pure: {proof:?}"
        );
    }
}

#[test]
fn package_effects_reject_implicit_commit_mixes_and_unknown_dynamic_sql() {
    use oraclemcp_guard::{OperatingLevel, RoutineEffectsV1};
    assert_eq!(
        package_effects_level(&RoutineEffectsV1::new([RoutineEffect::Dml])),
        Ok(OperatingLevel::ReadWrite)
    );
    assert_eq!(
        package_effects_level(&RoutineEffectsV1::new([RoutineEffect::Ddl])),
        Ok(OperatingLevel::Ddl)
    );
    for effects in [
        vec![RoutineEffect::Dml, RoutineEffect::Ddl],
        vec![RoutineEffect::Dml, RoutineEffect::Admin],
        vec![RoutineEffect::Ddl, RoutineEffect::DynamicSql],
        vec![RoutineEffect::Admin],
    ] {
        assert!(package_effects_level(&RoutineEffectsV1::new(effects)).is_err());
    }
}

#[test]
fn package_literal_projection_preserves_source_order_and_duplicate_events() {
    let source = "BEGIN EXECUTE IMMEDIATE 'CREATE TABLE Z(ID NUMBER)'; EXECUTE IMMEDIATE 'CREATE TABLE A(ID NUMBER)'; EXECUTE IMMEDIATE 'CREATE TABLE Z(ID NUMBER)'; END;";
    let parsed = crate::plsql_tools::on_engine_stack(|| {
        parse_with_backend(
            source,
            FileId::new(1),
            &Antlr4RustBackend::new(),
            &ParseOptions::default(),
        )
    })
    .unwrap();
    assert!(parsed.is_clean());
    assert!(!parsed.was_recovered());
    let literals = source_literals(&parsed, 0).unwrap();
    let z = "CREATE TABLE Z(ID NUMBER)".to_owned();
    let a = "CREATE TABLE A(ID NUMBER)".to_owned();
    assert_eq!(
        source_ordered_literal_sql(&literals, vec![a.clone(), z.clone(), z.clone()]).unwrap(),
        vec![z.clone(), a.clone(), z.clone()]
    );
    assert!(
        source_ordered_literal_sql(&literals, vec![z, a]).is_err(),
        "an omitted duplicate must not become a smaller closure"
    );
}

#[test]
#[ignore = "requires the local FREE23 lab"]
fn custom_tool_live_package_source_and_scalar_wrapper() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("oraclemcp::mutation_closure=debug")
        .try_init();
    use oraclemcp_db::{OracleConnectOptions, OracleRoutineArg, RustOracleConnection};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    let options = OracleConnectOptions {
        connect_string: std::env::var("ORACLEMCP_TEST_DSN").unwrap(),
        username: Some(std::env::var("ORACLEMCP_TEST_USER").unwrap()),
        password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").unwrap()),
        call_timeout: Some(Duration::from_secs(20)),
        ..Default::default()
    };
    assert!(options.connect_string.starts_with("localhost:1523/"));
    let reactor = asupersync::runtime::reactor::create_reactor().unwrap();
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(reactor)
        .build()
        .unwrap();
    runtime.block_on(async move {
            let cx = Cx::current().unwrap();
            let conn = RustOracleConnection::connect(&cx, options).await.unwrap();
            let context = oraclemcp_db::read_catalog_resolve_context(&cx, &conn, Default::default(), Default::default()).await.unwrap();
            let owner = &context.connected_schema;
            assert!(simple(owner));
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros();
            let name = format!("OMCP_P1013_{nonce:X}");
            conn.execute(&cx, &format!("CREATE OR REPLACE PACKAGE \"{owner}\".\"{name}\" AUTHID DEFINER AS FUNCTION INC(PX NUMBER) RETURN NUMBER; END;"), &[]).await.unwrap();
            let outcome: Result<(), String> = async {
                conn.execute(&cx, &format!("CREATE OR REPLACE PACKAGE BODY \"{owner}\".\"{name}\" AS FUNCTION INC(PX NUMBER) RETURN NUMBER IS BEGIN RETURN PX + 1; END; END;"), &[]).await.map_err(|e| e.to_string())?;
                let mut source = read_mutation_routine_source(&cx, &conn, owner, &name, "PACKAGE BODY", Some("INC")).await.map_err(|e| format!("source: {e:?}"))?;
                source.use_context = MutationRoutineUse::CustomToolCall;
                let config = format!(r#"[[tool]]
name = "app_increment"
description = "Live source-backed scalar"
closure_sha256 = "{}"
routine = {{ owner = "{owner}", package = "{name}", member = "INC", subprogram_id = {} }}
args = [{{ oracle_type = "NUMBER", direction = "RETURN", bind_name = "result" }}, {{ oracle_name = "PX", oracle_type = "NUMBER", direction = "IN", bind_name = "x" }}]
params = [{{ name = "x", type = "integer", required = true }}]
"#, "a".repeat(64), source.subprogram_id.unwrap());
                let def = oraclemcp_core::parse_tools_file(&config).map_err(|e| e.to_string())?.remove(0);
                let proof = EngineMutationEffects.prove_package_call(&cx, &conn, &source, &def.args).await.map_err(|e| format!("package proof: {e:?}"))?;
                if oraclemcp_guard::admit(&proof.proof.effects, oraclemcp_guard::AdmissionContext::CustomToolCall) != Ok(oraclemcp_guard::OperatingLevel::ReadOnly) { return Err("pure arithmetic package was not proven READ_ONLY".into()); }
                let rows = run_catalog_query(&cx, &conn, CatalogQueryId::MemberArguments, &[owner.as_str().into(), name.as_str().into(), "INC".into(), 257_i64.into()]).await.map_err(|e| e.to_string())?;
                let wrapper = oraclemcp_core::package_call_wrapper(&def, &rows).map_err(|e| e.to_string())?;
                let result = conn.call_routine(&cx, &wrapper.sql, &[oraclemcp_db::OracleRoutineArg::input(oraclemcp_db::OracleBind::I64(41)).map_err(|e| e.to_string())?, OracleRoutineArg::return_output(2, 1, 22)]).await.map_err(|e| e.to_string())?;
                if result.out_binds().len() != 1 || result.out_binds()[0].value.as_deref() != Some("42") { return Err(format!("unexpected scalar output: {:?}", result.out_binds())); }
                Ok(())
            }.await;
            conn.execute(&cx, &format!("DROP PACKAGE \"{owner}\".\"{name}\""), &[]).await.expect("remove run-owned package fixture");
            conn.close(&cx).await.unwrap();
            outcome.unwrap();
        });
}

#[test]
fn column_evidence_preserves_wildcard_visibility_and_requires_complete_rows() {
    use oraclemcp_db::OracleCell;
    let row = |name: &str, position: Option<&str>| OracleRow {
        columns: vec![
            (
                "OWNER".into(),
                OracleCell::new("VARCHAR2", Some("APP".into())),
            ),
            (
                "TABLE_NAME".into(),
                OracleCell::new("VARCHAR2", Some("T".into())),
            ),
            (
                "COLUMN_NAME".into(),
                OracleCell::new("VARCHAR2", Some(name.into())),
            ),
            (
                "COLUMN_ID".into(),
                OracleCell::new("NUMBER", position.map(str::to_owned)),
            ),
        ],
    };
    let n = row("N", Some("1"));
    let hidden = row("MixedCase", None);
    let columns = relation_columns("APP", "T", &[n.clone(), hidden]).unwrap();
    assert_eq!(columns.visible, BTreeSet::from(["N".into()]));
    assert_eq!(columns.invisible, BTreeSet::from(["MixedCase".into()]));
    let mut missing = n.clone();
    missing.columns.pop();
    assert!(relation_columns("OTHER", "T", std::slice::from_ref(&n)).is_none());
    for bad in [
        vec![],
        vec![n.clone(), n],
        vec![missing],
        vec![row("N", Some("invalid"))],
    ] {
        assert!(relation_columns("APP", "T", &bad).is_none());
    }
}

#[test]
#[ignore = "requires a Free23 slot and a fixture account with the documented catalog grant"]
fn live_bare_sql_column_and_function_proofs() {
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(asupersync::runtime::reactor::create_reactor().unwrap())
        .build()
        .unwrap();
    runtime.block_on(check_live_bare_sql_proofs());
}

async fn check_live_bare_sql_proofs() {
    use oraclemcp_db::{OracleConnectOptions, RustOracleConnection};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    let options = OracleConnectOptions {
        connect_string: std::env::var("ORACLEMCP_TEST_DSN").unwrap(),
        username: Some(std::env::var("ORACLEMCP_TEST_USER").unwrap()),
        password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").unwrap()),
        call_timeout: Some(Duration::from_secs(20)),
        ..Default::default()
    };
    assert!(options.connect_string.starts_with("localhost:1523/"));
    let cx = Cx::current().unwrap();
    let conn = RustOracleConnection::connect(&cx, options).await.unwrap();
    let context = oraclemcp_db::read_catalog_resolve_context(
        &cx,
        &conn,
        Default::default(),
        Default::default(),
    )
    .await
    .unwrap();
    let owner = context.connected_schema.as_str();
    assert!(simple(owner));
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros();
    let table = format!("OMCP_NC_T{nonce:X}");
    let value = format!("OMCP_NC_V{nonce:X}");
    let package = format!("OMCP_NC_P{nonce:X}");
    let column_proc = format!("OMCP_NC_C{nonce:X}");
    let callback_proc = format!("OMCP_NC_F{nonce:X}");
    let column_fn = format!("OMCP_NC_S{nonce:X}");
    let callback_fn = format!("OMCP_NC_B{nonce:X}");
    let invoker_fn = format!("OMCP_NC_I{nonce:X}");
    let changing_package = format!("OMCP_NC_R{nonce:X}");
    let body = |name: &str, expression: &str| {
        format!(
            "FUNCTION {name} RETURN NUMBER IS v NUMBER; BEGIN SELECT {expression} INTO v FROM {owner}.{table}; RETURN v; END;"
        )
    };
    let procedure = |name: &str, expression: &str| {
        format!(
            "CREATE PROCEDURE {name} IS v NUMBER; BEGIN SELECT {expression} INTO v FROM {owner}.{table}; END;"
        )
    };
    let mut created = Vec::new();
    let fixture = [
        (
            "PACKAGE",
            &changing_package,
            format!(
                "CREATE PACKAGE {changing_package} AS n CONSTANT NUMBER := 17; PROCEDURE p; END;"
            ),
        ),
        (
            "TABLE",
            &table,
            format!("CREATE TABLE {table} AS SELECT 13 AS N FROM SYS.DUAL"),
        ),
        (
            "FUNCTION",
            &value,
            format!("CREATE FUNCTION {value} RETURN NUMBER IS BEGIN RETURN 29; END;"),
        ),
        ("PROCEDURE", &column_proc, procedure(&column_proc, "N")),
        (
            "PROCEDURE",
            &callback_proc,
            procedure(&callback_proc, &value),
        ),
        (
            "FUNCTION",
            &column_fn,
            format!("CREATE {}", body(&column_fn, "N")),
        ),
        (
            "FUNCTION",
            &callback_fn,
            format!("CREATE {}", body(&callback_fn, &value)),
        ),
        (
            "FUNCTION",
            &invoker_fn,
            format!(
                "CREATE FUNCTION {invoker_fn} RETURN NUMBER AUTHID CURRENT_USER IS v NUMBER; BEGIN SELECT N INTO v FROM {table}; RETURN v; END;"
            ),
        ),
        (
            "PACKAGE",
            &package,
            format!(
                "CREATE PACKAGE {package} AS FUNCTION BY_COL RETURN NUMBER; FUNCTION BY_FUNC RETURN NUMBER; END;"
            ),
        ),
    ];
    let package_body = format!(
        "CREATE PACKAGE BODY {package} AS {} {} END;",
        body("BY_COL", "N"),
        body("BY_FUNC", &value)
    );
    let outcome: Result<(), String> = async {
        for (kind, name, ddl) in fixture {
            conn.execute(&cx, &ddl, &[])
                .await
                .map_err(|e| e.to_string())?;
            created.push((kind, name));
        }
        conn.execute(&cx, &package_body, &[])
            .await
            .map_err(|e| e.to_string())?;

        let sql = format!("SELECT N AS COL_VALUE, {value} AS FN_VALUE FROM {table}");
        let rows = conn
            .query_rows(&cx, &sql, &[])
            .await
            .map_err(|e| e.to_string())?;
        if rows.len() != 1
            || rows[0].text("COL_VALUE") != Some("13")
            || rows[0].text("FN_VALUE") != Some("29")
        {
            return Err(
                "Oracle did not resolve the run-owned column and function to their distinct values"
                    .into(),
            );
        }

        let mut errors = Vec::new();
        let prior =
            read_mutation_routine_source(&cx, &conn, owner, &changing_package, "PACKAGE", None)
                .await
                .map_err(|e| format!("read declaration-only package: {e:?}"))?;
        revalidate_bodyless_package(&cx, &conn, &prior)
            .await
            .map_err(|e| format!("initial declaration-only proof: {e:?}"))?;
        let added_body = format!(
            "CREATE PACKAGE BODY {changing_package} AS PROCEDURE p IS BEGIN NULL; END; END;"
        );
        conn.execute(&cx, &added_body, &[])
            .await
            .map_err(|e| e.to_string())?;
        if revalidate_bodyless_package(&cx, &conn, &prior).await
            != Err(Unknown::EffectSourceMismatch)
        {
            errors.push(
                "a package body appeared without invalidating the declaration-only proof"
                    .to_owned(),
            );
        }
        let invoker =
            read_mutation_routine_source(&cx, &conn, owner, &invoker_fn, "FUNCTION", None).await;
        if !matches!(invoker, Err(Unknown::EffectProofUnavailable)) {
            errors.push(format!(
                "unexpected invoker-rights source result for {invoker_fn}: {invoker:?}"
            ));
        }
        for (object, kind, member, expect_column) in [
            (&package, "PACKAGE BODY", Some("BY_COL"), true),
            (&package, "PACKAGE BODY", Some("BY_FUNC"), false),
            (&column_proc, "PROCEDURE", None, true),
            (&callback_proc, "PROCEDURE", None, false),
            (&column_fn, "FUNCTION", None, true),
            (&callback_fn, "FUNCTION", None, false),
        ] {
            if let Err(message) =
                check_bare_sql_effect(&cx, &conn, owner, object, kind, member, expect_column).await
            {
                errors.push(format!("{object}/{member:?}: {message}"));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join(", "))
        }
    }
    .await;
    let mut cleanup_errors = Vec::new();
    for (kind, name) in created.into_iter().rev() {
        let purge = if kind == "TABLE" { " PURGE" } else { "" };
        if let Err(e) = conn
            .execute(&cx, &format!("DROP {kind} {owner}.{name}{purge}"), &[])
            .await
        {
            cleanup_errors.push(format!("{kind} {name}: {e}"));
        }
    }
    conn.close(&cx).await.unwrap();
    assert!(
        cleanup_errors.is_empty(),
        "{cleanup_errors:?}, proof {outcome:?}"
    );
    outcome.unwrap();
}

async fn check_bare_sql_effect(
    cx: &Cx,
    conn: &dyn OracleConnection,
    owner: &str,
    object: &str,
    kind: &str,
    member: Option<&str>,
    expect_column: bool,
) -> Result<(), String> {
    let mut source = read_mutation_routine_source(cx, conn, owner, object, kind, member)
        .await
        .map_err(|e| format!("source: {e:?}"))?;
    let result = if member.is_some() {
        source.use_context = MutationRoutineUse::CustomToolCall;
        Box::pin(EngineMutationEffects.prove_package_call(cx, conn, &source, &[]))
            .await
            .map(|p| p.proof)
            .map_err(|error| error.uncertainty())
    } else {
        Box::pin(EngineMutationEffects.prove_source(cx, conn, &source)).await
    };
    match (expect_column, result) {
        (true, Ok(proof))
            if proof.effects == oraclemcp_guard::RoutineEffectsV1::new([RoutineEffect::ReadDb]) =>
        {
            Ok(())
        }
        (false, Err(Unknown::EffectProofUnavailable)) => Ok(()),
        (_, actual) => Err(format!("unexpected proof: {actual:?}")),
    }
}

fn statements(source: &str) -> Vec<plsql_ir::Statement> {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("policy.sql"), source).unwrap();
    let run = plsql_engine::analyze_project(plsql_engine::AnalysisRequest {
        project_root: project.path().to_owned(),
        cache: plsql_engine::CacheConfig {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    run.invocation_index
        .units
        .get("APP.PF")
        .unwrap()
        .statements
        .clone()
}

#[test]
fn policy_predicate_returns_require_complete_top_level_coverage() {
    for body in [
        "BEGIN RETURN NULL; END;",
        "BEGIN RETURN '1=1'; END;",
        "BEGIN RETURN '1 = 1'; END;",
    ] {
        let source = format!(
            "CREATE OR REPLACE FUNCTION APP.PF(S VARCHAR2, O VARCHAR2) RETURN VARCHAR2 IS {body}"
        );
        let statements = statements(&source);
        assert_eq!(constant_policy_returns(&source, &statements), Ok(1));
    }
    for body in [
        "BEGIN RETURN 'APP.LOG_HIT() = 1'; END;",
        "BEGIN IF S = 'X' THEN RETURN NULL; END IF; RETURN '1=1'; END;",
        "BEGIN IF S = 'X' THEN RETURN 'APP.LOG_HIT() = 1'; END IF; RETURN NULL; END;",
        "BEGIN RETURN NULL; EXCEPTION WHEN OTHERS THEN RETURN 'APP.LOG_HIT() = 1'; END;",
        "BEGIN RETURN ''; END;",
    ] {
        let source = format!(
            "CREATE OR REPLACE FUNCTION APP.PF(S VARCHAR2, O VARCHAR2) RETURN VARCHAR2 IS {body}"
        );
        let statements = statements(&source);
        assert_eq!(
            constant_policy_returns(&source, &statements),
            Err(Unknown::EffectProofUnavailable),
            "{body}"
        );
    }
}
