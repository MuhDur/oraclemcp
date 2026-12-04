// Scoped-grant operator routes (bead pvlqq.15.9): redacted list, revoke-only
// tightening, and the absence of any create/extend/widen route. Included
// into the http test module like the other operator test documents.
const GRANT_CANARY: &str = "OMCP-CANARY-7731";
const GRANT_SESSION_SECRET: &str = "mcp-session-secret-0042";

fn scoped_grant_fixture(
    binding: oraclemcp_guard::ExecGrantBinding,
) -> oraclemcp_guard::ScopedGrant {
    use oraclemcp_guard::{
        ColumnIdent, GrantComparison, GrantOp, GrantOperand, GrantPredicateV1, GrantValue,
    };
    scoped_grant_fixture_with(
        binding,
        GrantPredicateV1::new(vec![GrantComparison {
            column: ColumnIdent::new("TENANT").unwrap(),
            op: GrantOp::Eq,
            operand: GrantOperand::Single(GrantValue::text(GRANT_CANARY).unwrap()),
        }]),
    )
}

fn scoped_grant_fixture_with(
    binding: oraclemcp_guard::ExecGrantBinding,
    row_predicate: oraclemcp_guard::GrantPredicateV1,
) -> oraclemcp_guard::ScopedGrant {
    use oraclemcp_guard::{
        CatalogGeneration, ClosureFingerprints, ColumnIdent, EffectiveCeiling, GrantContainer,
        GrantLimits, GrantTargetIdentity, LastDdlTime, ScopedGrant, ScopedGrantRequest,
    };
    let request = ScopedGrantRequest {
        profile: "dev".into(),
        binding,
        verbs: vec!["UPDATE".into()],
        target: GrantTargetIdentity {
            owner: "OMCP_FX_T159".into(),
            object_name: "ORDERS".into(),
            object_id: 1,
            data_object_id: Some(1),
            container: GrantContainer {
                con_id: 3,
                con_uid: 7,
            },
            edition: None,
            catalog_generation: CatalogGeneration(1),
            resolved_via: None,
        },
        columns: std::collections::BTreeSet::from([ColumnIdent::new("STATUS").unwrap()]),
        row_predicate,
        limits: GrantLimits {
            max_rows_per_statement: 2,
            max_statements: 3,
            max_total_rows: 5,
        },
        ttl: Duration::from_secs(300),
        commit_allowed: false,
        closure: ClosureFingerprints::new(),
        last_ddl_time: LastDdlTime::new("2026-09-01T10:00:00").unwrap(),
    };
    ScopedGrant::new(
        request,
        EffectiveCeiling {
            profile_max_level: OperatingLevel::Admin,
            oauth_ceiling: None,
        },
        false,
        &[9; 32],
    )
    .unwrap()
}

struct GrantFixture {
    registry: Arc<ScopedGrantRegistry>,
    store: Arc<oraclemcp_guard::ScopedGrantStore>,
    binding: oraclemcp_guard::ExecGrantBinding,
    local_id: String,
    scope_digest: String,
}

fn grant_fixture() -> GrantFixture {
    let registry = Arc::new(ScopedGrantRegistry::default());
    let store = Arc::new(oraclemcp_guard::ScopedGrantStore::new());
    registry.register(&store, "self_confirmation");
    let binding =
        oraclemcp_guard::ExecGrantBinding::new(GRANT_SESSION_SECRET, "lane-7", "oauth:alice", 1);
    let grant = scoped_grant_fixture(binding.clone());
    let scope_digest = grant.status().scope_digest;
    let local_id = store.issue(grant).unwrap();
    GrantFixture {
        registry,
        store,
        binding,
        local_id,
        scope_digest,
    }
}

fn operator_grant_request(method: &str, path: &str, body: &Value, loopback: bool) -> HttpRequest {
    HttpRequest::new(
        method,
        path,
        [
            ("host", "127.0.0.1"),
            ("content-type", "application/json"),
            ("accept", "application/json"),
        ],
        if method == "GET" {
            Vec::new()
        } else {
            body.to_string().into_bytes()
        },
    )
    .with_peer_loopback(loopback)
}

fn grants_get(cfg: &HttpTransportConfig) -> HttpResponse {
    handle_http_request(
        &test_server(),
        cfg,
        operator_grant_request("GET", "/operator/v1/grants", &Value::Null, true),
    )
}

fn grant_revoke_post(cfg: &HttpTransportConfig, grant_id: &str) -> HttpResponse {
    handle_http_request(
        &test_server(),
        cfg,
        operator_grant_request(
            "POST",
            "/operator/v1/grants/revoke",
            &json!({ "grant_id": grant_id }),
            true,
        ),
    )
}

#[test]
fn operator_grants_list_redacted() {
    let fx = grant_fixture();
    // A second dispatcher's store: its revoked grant is not listed, and its
    // stateless binding (lane id == session id) never echoes the session id.
    let other = Arc::new(oraclemcp_guard::ScopedGrantStore::new());
    fx.registry.register(&other, "self_confirmation");
    let stateless = oraclemcp_guard::ExecGrantBinding::new(
        "stateless-session-secret",
        "stateless-session-secret",
        "process",
        1,
    );
    let live = other
        .issue(scoped_grant_fixture(stateless.clone()))
        .unwrap();
    let dead = other
        .issue(scoped_grant_fixture(stateless.clone()))
        .unwrap();
    crate::lane::block_on_lane_bridge(other.drop_grant(&dead, &stateless)).unwrap();
    let (auditor, _sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        scoped_grants: Some(Arc::clone(&fx.registry)),
        ..Default::default()
    };
    let response = grants_get(&cfg);
    assert_eq!(response.status, 200);
    let raw = String::from_utf8_lossy(&response.body).into_owned();
    for secret in [
        GRANT_CANARY,
        GRANT_SESSION_SECRET,
        "stateless-session-secret",
        "sgr1.",
        "\"confirm\"",
        "\"grant\"",
        "signature",
    ] {
        assert!(!raw.contains(secret), "{secret} leaked into {raw}");
    }
    let body = response_json(&response);
    assert_eq!(body["data"]["source"], "scoped_grant_store");
    let grants = body["data"]["grants"].as_array().expect("grants array");
    assert_eq!(
        grants.len(),
        2,
        "only the live grants are listed: {grants:?}"
    );
    let row = grants
        .iter()
        .find(|row| row["lane_id"] == "lane-7")
        .expect("lane-bound grant row");
    assert_eq!(row["grant_id"], format!("{}.0", fx.local_id));
    assert_eq!(row["state"], "active");
    assert_eq!(row["suspend_reason"], Value::Null);
    assert_eq!(row["approval_mode"], "self_confirmation");
    assert_eq!(row["profile"], "dev");
    assert_eq!(
        row["subject_id_hash"],
        operator_subject_id_hash("oauth:alice")
    );
    assert!(
        row["session_id_hash"]
            .as_str()
            .unwrap()
            .starts_with("session-sha256:")
    );
    assert_eq!(row["target"]["owner"], "OMCP_FX_T159");
    assert_eq!(row["target"]["object_name"], "ORDERS");
    assert_eq!(row["verbs"], json!(["UPDATE"]));
    assert_eq!(row["columns"], json!(["STATUS"]));
    let predicate = row["predicate"].as_str().expect("predicate structure");
    assert!(predicate.contains("TENANT"), "{predicate}");
    assert!(predicate.contains("<redacted:"), "{predicate}");
    assert_eq!(row["limits"]["max_total_rows"], 5);
    assert_eq!(row["remaining_rows"], 5);
    assert_eq!(row["remaining_statements"], 3);
    assert_eq!(row["ttl_ms"], 300_000);
    assert!(row["remaining_ttl_ms"].as_u64().unwrap() <= 300_000);
    assert_eq!(row["scope_digest"], fx.scope_digest);
    let stateless_row = grants
        .iter()
        .find(|row| row["grant_id"] == format!("{live}.1"))
        .expect("stateless grant row");
    assert_eq!(stateless_row["lane_id"], Value::Null);

    let unavailable = grants_get(&HttpTransportConfig {
        operator_auditor: Some(operator_auditor().0),
        ..Default::default()
    });
    assert_eq!(response_json(&unavailable)["data"]["source"], "unavailable");
    assert_eq!(response_json(&unavailable)["data"]["grants"], json!([]));
}

/// Bead a4h1c: the operator list redacts every operand kind (None, Single, a
/// multi-value IN list, both Range bounds) and keeps the predicate structure.
#[test]
fn operator_grants_list_redacts_every_operand_kind() {
    use oraclemcp_guard::{
        ColumnIdent, GrantComparison, GrantOp, GrantOperand, GrantPredicateV1, GrantValue,
    };
    const SINGLE: &str = "OMCP-SGL-CANARY-4417";
    const LIST: [&str; 3] = [
        "OMCP-LST-CANARY-A1",
        "OMCP-LST-CANARY-B2",
        "OMCP-LST-CANARY-C3",
    ];
    const LOW: &str = "2093-01-02T03:04:05";
    const HIGH: &str = "2094-02-03T04:05:06";
    let text = |v: &str| GrantValue::text(v).unwrap();
    let col = |name: &str| ColumnIdent::new(name).unwrap();
    let predicate = GrantPredicateV1::new(vec![
        GrantComparison {
            column: col("DELETED_AT"),
            op: GrantOp::IsNull,
            operand: GrantOperand::None,
        },
        GrantComparison {
            column: col("TENANT"),
            op: GrantOp::Eq,
            operand: GrantOperand::Single(text(SINGLE)),
        },
        GrantComparison {
            column: col("REGION"),
            op: GrantOp::In,
            operand: GrantOperand::List(LIST.iter().map(|v| text(v)).collect()),
        },
        GrantComparison {
            column: col("CREATED"),
            op: GrantOp::Between,
            operand: GrantOperand::Range(
                GrantValue::date(LOW).unwrap(),
                GrantValue::date(HIGH).unwrap(),
            ),
        },
    ]);
    let registry = Arc::new(ScopedGrantRegistry::default());
    let store = Arc::new(oraclemcp_guard::ScopedGrantStore::new());
    registry.register(&store, "self_confirmation");
    let binding =
        oraclemcp_guard::ExecGrantBinding::new(GRANT_SESSION_SECRET, "lane-7", "oauth:alice", 1);
    store
        .issue(scoped_grant_fixture_with(binding, predicate))
        .unwrap();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(operator_auditor().0),
        scoped_grants: Some(registry),
        ..Default::default()
    };
    let response = grants_get(&cfg);
    assert_eq!(response.status, 200);
    let raw = String::from_utf8_lossy(&response.body).into_owned();
    for canary in [SINGLE, LOW, HIGH, "CANARY"].into_iter().chain(LIST) {
        assert!(!raw.contains(canary), "{canary} leaked into {raw}");
    }
    let body = response_json(&response);
    let grants = body["data"]["grants"].as_array().expect("grants array");
    assert_eq!(grants.len(), 1, "{grants:?}");
    assert_eq!(
        grants[0]["predicate"],
        "DELETED_AT IS NULL AND TENANT = <redacted:TEXT> AND REGION IN \
         (<redacted:TEXT>, <redacted:TEXT>, <redacted:TEXT>) AND CREATED BETWEEN \
         <redacted:DATE> AND <redacted:DATE>"
    );
}

#[test]
fn operator_grants_revoke_then_agent_use_refused() {
    let fx = grant_fixture();
    let (auditor, sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        scoped_grants: Some(Arc::clone(&fx.registry)),
        ..Default::default()
    };
    let grant_id = response_json(&grants_get(&cfg))["data"]["grants"][0]["grant_id"]
        .as_str()
        .expect("listed grant id")
        .to_owned();
    let before = sink.records().len();
    let revoked = grant_revoke_post(&cfg, &grant_id);
    assert_eq!(
        sink.records().len(),
        before + 3,
        "attempt, grant drop, terminal"
    );
    assert_eq!(
        revoked.status,
        200,
        "{}",
        String::from_utf8_lossy(&revoked.body)
    );
    let body = response_json(&revoked);
    assert_eq!(body["data"]["status"], "revoked");
    assert_eq!(body["data"]["changed"], true);
    assert_eq!(body["data"]["grant_id"], grant_id);

    // The agent's next use of that grant is refused with GRANT_REVOKED.
    let refused = fx.store.get(&fx.local_id, &fx.binding).unwrap_err();
    assert_eq!(refused.code(), "GRANT_REVOKED");
    assert!(fx.store.reserve(&fx.local_id, &fx.binding, 1).is_err());
    assert_eq!(
        response_json(&grants_get(&cfg))["data"]["grants"],
        json!([])
    );

    // Audited like the MCP drop: one grant_request record between the
    // operator attempt and its terminal, carrying the grant's scope digest.
    let records = sink.records()[before..before + 3].to_vec();
    assert_eq!(records[0].tool, "operator_api");
    assert_eq!(records[2].tool, "operator_api");
    let drop = &records[1];
    assert_eq!(drop.tool, "oracle_request_grant");
    assert_eq!(drop.danger_level, "GUARDED");
    assert_eq!(drop.outcome, AuditOutcome::Succeeded);
    assert!(drop.hash_is_valid());
    let request = drop
        .db_evidence
        .as_ref()
        .and_then(|evidence| evidence.grant_request.as_ref())
        .expect("grant_request evidence");
    assert_eq!(request.action, "drop");
    assert_eq!(request.approval_mode, "self_confirmation");
    assert_eq!(request.scope_digest, fx.scope_digest);
    for record in &records {
        let text = serde_json::to_string(record).unwrap();
        assert!(!text.contains(GRANT_CANARY));
        assert!(!text.contains(GRANT_SESSION_SECRET));
    }

    // Idempotent: a second revoke changes nothing and writes no grant record.
    let again = grant_revoke_post(&cfg, &grant_id);
    assert_eq!(again.status, 200);
    assert_eq!(response_json(&again)["data"]["changed"], false);
    let grant_records = sink
        .records()
        .iter()
        .filter(|record| record.tool == "oracle_request_grant")
        .count();
    assert_eq!(grant_records, 1);
    let unknown = grant_revoke_post(&cfg, "sgrant-1-99.0");
    assert_eq!(unknown.status, 404);
    assert_eq!(
        response_json(&unknown)["data"]["error"],
        "operator_grant_not_found"
    );
}

#[test]
fn operator_grants_revoke_leaves_grant_unchanged_when_audit_fails() {
    let fx = grant_fixture();
    // The attempt record succeeds; the grant revocation record is the next
    // append and fails, so the grant must stay usable.
    let (auditor, _sink) = terminal_failing_operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        scoped_grants: Some(Arc::clone(&fx.registry)),
        ..Default::default()
    };
    let response = grant_revoke_post(&cfg, &format!("{}.0", fx.local_id));
    assert_ne!(response.status, 200);
    assert!(fx.store.get(&fx.local_id, &fx.binding).is_ok());
}

#[test]
fn operator_grants_revoke_requires_operator_auth() {
    let fx = grant_fixture();
    let grant_id = format!("{}.0", fx.local_id);
    let body = json!({ "grant_id": grant_id });
    let (auditor, sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(Arc::clone(&auditor)),
        scoped_grants: Some(Arc::clone(&fx.registry)),
        ..Default::default()
    };
    // Not the loopback owner and no operator principal.
    for request in [
        operator_grant_request("POST", "/operator/v1/grants/revoke", &body, false),
        operator_grant_request("GET", "/operator/v1/grants", &Value::Null, false),
    ] {
        let refused = handle_http_request(&test_server(), &cfg, request);
        assert_eq!(refused.status, 403);
        assert_eq!(
            response_json(&refused)["error"],
            "operator_authority_required"
        );
    }
    assert!(sink.records().is_empty());
    assert!(fx.store.get(&fx.local_id, &fx.binding).is_ok());

    // Paired dashboard: cookie + CSRF + route-scoped action ticket and
    // same-origin headers are all required, exactly as for other operator POSTs.
    let dir = dashboard_test_dir("grant-revoke-auth");
    let auth = Arc::new(DashboardAuth::new(dir, "http://127.0.0.1").expect("dashboard auth"));
    let dashboard_cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        scoped_grants: Some(Arc::clone(&fx.registry)),
        dashboard_auth: Some(Arc::clone(&auth)),
        ..Default::default()
    };
    let paired = paired_dashboard_json_post(&auth, "/operator/v1/grants/revoke", &body);
    let strip = |name: &str| {
        let mut request = paired.clone();
        request.headers.retain(|(header, _)| header != name);
        request
    };
    let mut cross_site = paired.clone();
    for (header, value) in &mut cross_site.headers {
        if header == "origin" {
            *value = "http://evil.example".to_owned();
        }
    }
    let mut wrong_ticket = paired_dashboard_json_post(&auth, "/operator/v1/lanes/cancel", &body);
    wrong_ticket.path = "/operator/v1/grants/revoke".to_owned();
    for request in [
        strip("cookie"),
        strip(DASHBOARD_CSRF_HEADER),
        strip(DASHBOARD_ACTION_TICKET_HEADER),
        cross_site,
        wrong_ticket,
    ] {
        let refused = handle_http_request(&test_server(), &dashboard_cfg, request);
        assert!(
            matches!(refused.status, 401 | 403),
            "status {}",
            refused.status
        );
        assert!(fx.store.get(&fx.local_id, &fx.binding).is_ok());
    }

    let accepted = handle_http_request(&test_server(), &dashboard_cfg, paired);
    assert_eq!(
        accepted.status,
        200,
        "{}",
        String::from_utf8_lossy(&accepted.body)
    );
    assert_eq!(
        fx.store.get(&fx.local_id, &fx.binding).unwrap_err().code(),
        "GRANT_REVOKED"
    );
}

#[test]
fn operator_grants_no_create_route() {
    let fx = grant_fixture();
    let (auditor, _sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(WorkbenchDispatch {
        calls: Arc::clone(&calls),
    }));
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        scoped_grants: Some(Arc::clone(&fx.registry)),
        ..Default::default()
    };
    let grant_id = format!("{}.0", fx.local_id);
    let widen = json!({
        "grant_id": grant_id,
        "ttl_seconds": 3600,
        "max_total_rows": 1000,
        "columns": ["STATUS", "AMOUNT"],
    });
    let post = |path: &str, body: &Value| {
        handle_http_request(
            &server,
            &cfg,
            operator_grant_request("POST", path, body, true),
        )
    };
    // The list route is GET-only: a POST to it cannot create a grant.
    assert_eq!(post("/operator/v1/grants", &widen).status, 405);
    for path in [
        "/operator/v1/grants/create",
        "/operator/v1/grants/apply",
        "/operator/v1/grants/extend",
        "/operator/v1/grants/widen",
        "/operator/v1/grants/request",
        "/operator/v1/grants/revoke/extend",
        "/operator/v1/grants/sgrant-1-0.0/revoke",
    ] {
        let refused = post(path, &widen);
        assert_eq!(refused.status, 404, "{path}");
        assert_eq!(
            response_json(&refused)["data"]["error"],
            "operator_route_not_found",
            "{path}"
        );
    }
    // The revoke route accepts only a grant id; any widening field is refused
    // before the store is touched.
    let refused = post("/operator/v1/grants/revoke", &widen);
    assert_eq!(refused.status, 400);
    assert_eq!(
        response_json(&refused)["data"]["error"],
        "invalid_operator_grant_revoke"
    );
    // The gated action routes have no policy for the grant tool, so no
    // operator or browser request can preview, apply or extend a grant there.
    let grant_tool = json!({
        "tool": "oracle_request_grant",
        "arguments": { "action": "apply", "confirm": "forged" },
    });
    for route in [
        "/operator/v1/actions/preview",
        "/operator/v1/actions/confirm",
        "/operator/v1/actions/execute",
    ] {
        let refused = post(route, &grant_tool);
        let text = String::from_utf8_lossy(&refused.body).into_owned();
        assert_ne!(refused.status, 200, "{route}");
        assert!(
            text.contains("operator_action_tool_not_allowed"),
            "{route}: {text}"
        );
    }
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        0,
        "nothing reached a dispatcher"
    );
    let live = fx.store.list_live();
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].1.state, oraclemcp_guard::GrantState::Active);
    assert_eq!(live[0].1.rows_left, 5);
    assert_eq!(live[0].1.statements_left, 3);
    assert_eq!(live[0].1.scope.ttl_ms, 300_000);

    // The route table holds exactly the redacted read and the tightening class.
    assert_eq!(
        super::operator_action_policy::OPERATOR_GRANT_ROUTES,
        &[
            ("/operator/v1/grants", OperatorRouteKind::GrantsList),
            ("/operator/v1/grants/revoke", OperatorRouteKind::GrantRevoke),
        ]
    );
    let grant_posts = crate::operator_protocol::OPERATOR_ROUTE_SPECS
        .iter()
        .filter(|spec| spec.path.starts_with("/operator/v1/grants") && spec.method == "POST")
        .map(|spec| spec.path)
        .collect::<Vec<_>>();
    assert_eq!(grant_posts, ["/operator/v1/grants/revoke"]);
}
