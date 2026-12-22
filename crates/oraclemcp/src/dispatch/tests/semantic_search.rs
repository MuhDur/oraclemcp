//! `oracle_semantic_search`, and reads that name its `VECTOR_DISTANCE` built-in.

use super::*;

#[test]
fn semantic_text_search_requires_both_capabilities_before_a_read_can_escape() {
    let (dispatcher, state) = semantic_dispatcher();
    let response = dispatcher
        .dispatch(
            "oracle_semantic_search",
            json!({
                "over": {"table": "ORDERS", "column": "EMBEDDING"},
                "query_text": "synthetic local embedding request",
                "k": 1,
            }),
        )
        .expect("exactly one compatible local ONNX model admits the generated read");
    assert_eq!(response["metric"], json!("COSINE"));
    assert_eq!(response["k"], json!(1));
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 1);

    state
        .compatible
        .lock()
        .expect("semantic capability lock")
        .replace("21.0.0.0.0".to_owned());
    let refusal = dispatcher
        .dispatch(
            "oracle_semantic_search",
            json!({
                "over": {"table": "ORDERS", "column": "EMBEDDING"},
                "query_text": "must not silently fall back",
            }),
        )
        .expect_err("pre-23.4 COMPATIBLE refuses text embedding before the read");
    assert_eq!(refusal.error_class, ErrorClass::RuntimeStateRequired);
    assert_eq!(
        refusal
            .structured_reason
            .as_ref()
            .and_then(|reason| reason.offending_construct.as_deref()),
        Some("requires_23ai")
    );
    assert_eq!(
        state.caller_queries.load(Ordering::SeqCst),
        1,
        "the capability refusal never executes a caller-visible query"
    );
}

#[test]
fn semantic_vector_uses_served_connection_version_when_compatible_catalog_is_unavailable() {
    let (dispatcher, state) = semantic_dispatcher();
    *state
        .compatible_query_unavailable
        .lock()
        .expect("semantic capability error lock") = true;

    let response = dispatcher
        .dispatch(
            "oracle_semantic_search",
            json!({
                "over": {"table": "ORDERS", "column": "EMBEDDING"},
                "query_vector": [1.0, 0.0, 0.0],
                "k": 1,
            }),
        )
        .expect(
            "a live 23ai connection version proves native VECTOR when v$parameter is unavailable",
        );
    assert_eq!(response["rows"][0]["ID"], json!("1"));
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 1);
}

/// A function VECTOR_DISTANCE ran in these tools on Oracle 18c and 21c.
#[test]
fn no_read_tool_calls_a_routine_named_like_a_built_in() {
    let distance = "SELECT VECTOR_DISTANCE(t.embedding, '[1]') AS x FROM app.orders t";
    let read = |extra: Value| {
        let mut arguments = json!({"sql": distance});
        for (key, value) in extra.as_object().unwrap() {
            arguments[key] = value.clone();
        }
        arguments
    };
    let calls = [
        ("oracle_query", read(json!({}))),
        ("oracle_query", read(json!({"export": true}))),
        ("oracle_query", read(json!({"format": "arrow"}))),
        ("app_distance", json!({})),
        (
            "oracle_explain_plan",
            read(json!({"allow_plan_table_write": true})),
        ),
        (
            "oracle_semantic_search",
            json!({
                "over": {"table": "ORDERS", "column": "EMBEDDING"},
                "query_vector": [1.0, 0.0, 0.0],
                "k": 1,
            }),
        ),
    ];
    let lookups = |state: &SemanticGuardState| {
        let query = format!("query:{}", CatalogQueryId::UnprovenNameRoutines.spec().sql);
        let events = state.read_events.lock().unwrap();
        events.iter().filter(|event| **event == query).count()
    };
    for (tool, arguments) in calls {
        for kind in [
            None,
            Some("FUNCTION"),
            Some("TYPE"),
            Some("SYNONYM"),
            Some("ERROR"),
            Some("FULL"),
        ] {
            let state = Arc::new(SemanticGuardState::default());
            *state.shadowing_kind.lock().unwrap() = kind;
            let tools = oraclemcp_core::parse_tools_file(&format!(
                "[[tool]]\nname = \"app_distance\"\ndescription = \"Read\"\nsql = \"{distance}\"\n"
            ))
            .unwrap();
            let tools = oraclemcp_core::load_tools(
                &tools,
                &Classifier::engine_free_baseline(ClassifierConfig::new()),
                OperatingLevel::ReadOnly,
            )
            .unwrap();
            let dispatcher = OracleDispatcher::new_switchable_with_custom_tools(
                Box::new(SemanticGuardMock {
                    state: Arc::clone(&state),
                }),
                Some("dev".to_owned()),
                read_write_level(),
                Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
                CustomToolCatalog::new(tools),
                None,
            )
            .with_exports(Arc::new(oraclemcp_core::ExportRegistry::new()));
            let result = dispatcher.dispatch(tool, arguments.clone());
            let events = state.read_events.lock().unwrap().clone();
            let sent = |event: &&String| event.contains("VECTOR_DISTANCE(");
            let ran = events.iter().filter(sent).count();
            assert!(lookups(&state) > 0, "{tool} {kind:?}");
            if kind.is_none() {
                // This mock has no optimizer facts, which EXPLAIN needs after the lookup.
                if tool == "oracle_explain_plan" {
                    continue;
                }
                assert!(result.is_ok(), "{tool}: {result:?}");
                assert_eq!(ran, 1, "{tool}");
                continue;
            }
            let error = result.expect_err("a routine of that name has no proof");
            assert_eq!(ran, 0, "{tool} {kind:?}");
            if !matches!(kind, Some("ERROR" | "FULL")) {
                assert_eq!(error.error_class, ErrorClass::ForbiddenStatement);
                assert!(error.message.contains("VECTOR_DISTANCE"), "{error:?}");
            }
        }
    }
    // Oracle calls a function ID here, although the table has a column ID.
    let (dispatcher, state) = semantic_dispatcher();
    *state.shadowing_kind.lock().unwrap() = Some("FUNCTION");
    let sql = "SELECT REF(id) AS x FROM app.orders t";
    let error = dispatcher
        .dispatch("oracle_query", json!({ "sql": sql }))
        .expect_err("the function ID has no proof");
    assert!(error.message.starts_with("ID is the name"), "{error:?}");
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0);
    // Any other read has no such lookup.
    let (dispatcher, state) = semantic_dispatcher();
    dispatcher
        .dispatch(
            "oracle_query",
            json!({"sql": "SELECT t.id FROM app.orders t"}),
        )
        .expect("an ordinary read");
    assert_eq!(lookups(&state), 0);
}

#[test]
fn raw_query_cannot_claim_the_local_embedding_exception() {
    let (dispatcher, state) = semantic_dispatcher();
    let error = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT t.id FROM app.orders t ORDER BY VECTOR_DISTANCE(t.embedding, VECTOR_EMBEDDING(LOCAL_ONNX_MODEL USING :1), COSINE) FETCH FIRST :2 ROWS ONLY",
                "binds": ["caller supplied text", 1],
            }),
        )
        .expect_err("raw oracle_query must not inherit the local-model proof");
    assert_eq!(error.error_class, ErrorClass::OperatingLevelTooLow);
    assert_eq!(
        state.caller_queries.load(Ordering::SeqCst),
        0,
        "the unproven raw embedding expression never reaches Oracle"
    );
}

#[test]
fn semantic_hybrid_filter_is_bound_proven_and_cannot_widen() {
    let (dispatcher, state) = semantic_dispatcher();
    let response = dispatcher
        .dispatch(
            "oracle_semantic_search",
            json!({
                "over": {"table": "ORDERS", "column": "EMBEDDING"},
                "query_vector": [1.0, 0.0, 0.0],
                "k": 1,
                "filter": {"column": "LABEL", "value": "nearest"},
            }),
        )
        .expect("the server-owned equality predicate is a proven read");
    assert_eq!(response["rows"][0]["ID"], json!("1"));
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 1);
    let caller_sql = state
        .caller_sql
        .lock()
        .expect("caller SQL lock")
        .last()
        .cloned()
        .expect("the proven query reaches the mock once");
    assert!(
        caller_sql.contains("tool=oracle_semantic_search")
            && caller_sql.contains(
                "SELECT t.* FROM APP.ORDERS t WHERE t.LABEL = :1 ORDER BY \
                 VECTOR_DISTANCE(t.EMBEDDING, :2, COSINE) FETCH FIRST 1 ROWS ONLY"
            ),
        "the generated predicate has no caller SQL fragment: {caller_sql}"
    );
    assert_eq!(
        state
            .caller_binds
            .lock()
            .expect("caller bind lock")
            .last()
            .cloned(),
        Some(vec![
            OracleBind::String("nearest".to_owned()),
            OracleBind::String("[1,0,0]".to_owned()),
        ]),
        "the filter scalar remains a positional bind"
    );

    for filter in [
        json!("label = 'nearest' OR 1 = 1"),
        json!({"column": "LABEL", "value": "nearest", "or": "1=1"}),
        json!({"column": "LABEL OR 1=1", "value": "nearest"}),
    ] {
        let error = dispatcher
            .dispatch(
                "oracle_semantic_search",
                json!({
                    "over": {"table": "ORDERS", "column": "EMBEDDING"},
                    "query_vector": [1.0, 0.0, 0.0],
                    "filter": filter,
                }),
            )
            .expect_err("unproven or widening predicate must refuse");
        assert_eq!(error.error_class, ErrorClass::InvalidArguments, "{error:?}");
    }
    assert_eq!(
        state.caller_queries.load(Ordering::SeqCst),
        1,
        "refused hybrid predicates never reach Oracle"
    );

    let (masked_dispatcher, masked_state) = semantic_dispatcher();
    let masked_dispatcher = masked_dispatcher
        .with_result_masking_policy(Some(ResultMaskingPolicy::new(Vec::new(), true)));
    let error = masked_dispatcher
        .dispatch(
            "oracle_semantic_search",
            json!({
                "over": {"table": "ORDERS", "column": "EMBEDDING"},
                "query_vector": [1.0, 0.0, 0.0],
                "filter": {"column": "LABEL", "value": "nearest"},
            }),
        )
        .expect_err("a masked filter column would leak row presence");
    assert_eq!(error.error_class, ErrorClass::PolicyDenied);
    assert_eq!(
        masked_state.caller_queries.load(Ordering::SeqCst),
        0,
        "the egress-policy refusal occurs before a hybrid read"
    );
}

#[test]
fn semantic_text_search_refuses_an_absent_or_ambiguous_local_model() {
    let (dispatcher, state) = semantic_dispatcher();
    *state.embedding_models.lock().expect("semantic model lock") = Vec::new();
    let refusal = dispatcher
        .dispatch(
            "oracle_semantic_search",
            json!({
                "over": {"table": "ORDERS", "column": "EMBEDDING"},
                "query_text": "must not use a client-side model",
            }),
        )
        .expect_err("no local ONNX model refuses text embedding");
    assert_eq!(refusal.error_class, ErrorClass::RuntimeStateRequired);
    assert_eq!(
        refusal
            .structured_reason
            .as_ref()
            .and_then(|reason| reason.offending_construct.as_deref()),
        Some("no_in_db_model")
    );
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0);
}
