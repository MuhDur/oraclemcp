use super::operator::{OPERATOR_IDEMPOTENCY_TTL, OperatorEventTarget, config_error_value};
use crate::{
    ConnectionStatus, McpSurfaceDetail, McpSurfaceFuture, McpSurfaceState, McpToolCatalogSnapshot,
};

#[test]
fn config_preview_errors_keep_their_distinct_operator_codes() {
    for (error, status, expected_code) in [
        (
            ConfigOpsError::PreviewRequired,
            400,
            "config_preview_required",
        ),
        (
            ConfigOpsError::InvalidPreviewToken,
            409,
            "config_preview_token_invalid",
        ),
        (
            ConfigOpsError::PreviewExpired,
            409,
            "config_preview_expired",
        ),
        (
            ConfigOpsError::PreviewDraftChanged,
            409,
            "config_preview_draft_changed",
        ),
        (
            ConfigOpsError::PreviewConfirmationRequired,
            409,
            "config_preview_confirmation_required",
        ),
        (
            ConfigOpsError::FileTooLarge {
                path: std::path::PathBuf::from("profiles.toml"),
                max_bytes: 16 * 1024 * 1024,
            },
            413,
            "config_file_too_large",
        ),
    ] {
        let (actual_status, body) = config_error_value(error);
        assert_eq!(actual_status, status);
        assert_eq!(body["error"], serde_json::json!(expected_code));
        assert!(
            body["message"]
                .as_str()
                .is_some_and(|message| !message.is_empty())
        );
    }
}

#[test]
fn operator_api_routes_are_typed_json_404_and_parse_query() {
    let (auditor, sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        ..Default::default()
    };
    let response = handle_http_request(
        &test_server(),
        &cfg,
        HttpRequest::new(
            "GET",
            "/operator/v1/sessions?cursor=4%2F0&status=active&profile=prod",
            [("host", "127.0.0.1"), ("accept", "application/json")],
            Vec::new(),
        )
        .with_peer_loopback(true),
    );

    assert_eq!(response.status, 404);
    assert_eq!(response.header("content-type"), Some("application/json"));
    let body = response_json(&response);
    assert_eq!(body["protocol_version"], serde_json::json!("operator.v1"));
    assert_eq!(body["schema_version"], serde_json::json!(1));
    assert_eq!(
        body["data"]["error"],
        serde_json::json!("operator_route_not_found")
    );
    assert_eq!(body["data"]["query"]["cursor"], serde_json::json!("4/0"));
    assert_eq!(
        body["data"]["query"]["filters"]["status"],
        serde_json::json!("active")
    );
    assert_eq!(
        body["data"]["query"]["filters"]["profile"],
        serde_json::json!("prod")
    );
    let records = sink.records();
    assert_operator_audit_pair(&records, AuditDecision::Blocked, AuditOutcome::Failed);
    assert_eq!(
        records[0].sql_preview,
        "<sql text redacted; see sql_sha256>"
    );
    assert_eq!(
        records[0].sql_sha256,
        oraclemcp_audit::sha256_hex(b"GET /operator/v1/sessions")
    );
    assert_eq!(
        records[0].subject,
        AuditSubject::new("local-owner", "process-owner").with_authn_method("loopback")
    );

    let bad_host = handle_http_request(
        &test_server(),
        &cfg,
        HttpRequest::new(
            "GET",
            "/operator/v1/sessions",
            [("host", "attacker.example"), ("accept", "application/json")],
            Vec::new(),
        )
        .with_peer_loopback(true),
    );
    assert_eq!(bad_host.status, 403);
}

#[test]
fn operator_malformed_body_and_rate_limit_emit_blocked_terminal_records() {
    let (auditor, sink) = operator_auditor();
    let limiters = Arc::new(HttpRequestRateLimiters::new(HttpRequestRateLimitConfig {
        rate_per_second: 1,
        burst: 2,
        max_buckets: 8,
    }));
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        request_rate_limits: Arc::clone(&limiters),
        ..Default::default()
    };

    let malformed = handle_http_request(
        &test_server(),
        &cfg,
        operator_json_post(
            "/operator/v1/lanes/cancel",
            &serde_json::json!(["not", "an", "object"]),
        ),
    );
    assert_eq!(malformed.status, 400);

    let first_health = handle_http_request(
        &test_server(),
        &cfg,
        operator_json_get("/operator/v1/health"),
    );
    assert_eq!(first_health.status, 200);
    let throttled = handle_http_request(
        &test_server(),
        &cfg,
        operator_json_get("/operator/v1/health"),
    );
    assert_eq!(throttled.status, 429);

    let records = sink.records();
    assert_eq!(records.len(), 6);
    assert_operator_audit_pair(&records[0..2], AuditDecision::Blocked, AuditOutcome::Failed);
    assert_operator_audit_pair(
        &records[2..4],
        AuditDecision::Allowed,
        AuditOutcome::Succeeded,
    );
    assert_operator_audit_pair(&records[4..6], AuditDecision::Blocked, AuditOutcome::Failed);
    assert_ne!(
        records[2].correlation.as_ref().unwrap().request_sha256,
        records[4].correlation.as_ref().unwrap().request_sha256,
        "identical repeated routes must still have unique correlation ids"
    );
}

#[test]
fn operator_conflict_and_provider_failure_never_emit_success_terminals() {
    let (auditor, sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        ..Default::default()
    };

    let conflict = handle_http_request(
        &test_server(),
        &cfg,
        operator_json_post(
            "/operator/v1/lanes/cancel",
            &serde_json::json!({ "lane_id": "lane-a", "lane_generation": 7 }),
        ),
    );
    assert_eq!(conflict.status, 409);
    let unavailable = handle_http_request(
        &test_server(),
        &cfg,
        operator_json_get("/operator/v1/config"),
    );
    assert_eq!(unavailable.status, 503);

    let records = sink.records();
    assert_eq!(records.len(), 4);
    assert_operator_audit_pair(&records[0..2], AuditDecision::Blocked, AuditOutcome::Failed);
    assert_operator_audit_pair(&records[2..4], AuditDecision::Allowed, AuditOutcome::Failed);
}

#[test]
fn interrupted_operator_request_leaves_only_an_honest_pending_attempt() {
    let (auditor, sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        ..Default::default()
    };
    let request = operator_json_post(
        "/operator/v1/actions/execute",
        &serde_json::json!({ "tool": "oracle_query" }),
    );
    let subject = AuditSubject::new("local-owner", "process-owner").with_authn_method("loopback");

    let attempt = begin_operator_audit(&cfg, &subject, &request).expect("durable attempt");
    let records = sink.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].seq, attempt.seq);
    assert_eq!(records[0].outcome, AuditOutcome::Pending);
    assert_eq!(records[0].correlation.as_ref().unwrap().parent_seq, None);
    assert_eq!(
        records[0].correlation.as_ref().unwrap().request_sha256,
        attempt.request_sha256
    );
    assert!(records[0].hash_is_valid());
}

#[test]
fn mcp_protocol_version_header_is_enforced_before_dispatch() {
    let mut request = post(&init_body());
    request
        .headers
        .push(("mcp-protocol-version".to_owned(), "1900-01-01".to_owned()));

    let response = handle_http_request(&test_server(), &HttpTransportConfig::default(), request);

    assert_eq!(response.status, 400);
    assert_eq!(response.header("mcp-protocol-version"), Some("2025-11-25"));
    let body = response_json(&response);
    assert_eq!(
        body["error"],
        serde_json::json!("unsupported_protocol_version")
    );
    assert_eq!(
        body["supported"],
        serde_json::json!(["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"])
    );

    // Field-test regression: every negotiable protocol revision is accepted in
    // the header, so a client that negotiated an older version during
    // initialize is not rejected on subsequent requests.
    for supported in crate::capabilities::SUPPORTED_PROTOCOL_VERSIONS {
        let mut ok_request = post(&init_body());
        ok_request
            .headers
            .push(("mcp-protocol-version".to_owned(), (*supported).to_owned()));
        let ok_response =
            handle_http_request(&test_server(), &HttpTransportConfig::default(), ok_request);
        assert_ne!(
            ok_response.status, 400,
            "supported protocol version {supported} must not be rejected"
        );
    }
}

/// Bead oraclemcp-s693 — per-session protocol-revision hygiene over HTTP:
/// the negotiated version is stored per session; sessions that negotiated
/// 2025-06-18 or later must send MCP-Protocol-Version on every post-init
/// POST; older-negotiated sessions keep the historical leniency; and a
/// second initialize on a live session is rejected with a structured error.
#[test]
fn post_init_requests_require_the_protocol_version_header_per_negotiated_revision() {
    let cfg = HttpTransportConfig {
        json_response: true,
        stateful: true,
        session_store: Some(Arc::new(HttpSessionStore::default())),
        ..Default::default()
    };

    let session_for = |requested: &str| -> String {
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": requested,
                "capabilities": {},
                "clientInfo": { "name": "t", "version": "1.0" }
            }
        });
        handle_http_request(&test_server(), &cfg, post(&body))
            .header("mcp-session-id")
            .expect("initialize returns a session id")
            .to_owned()
    };

    let call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": { "name": "oracle_preview_sql", "arguments": { "sql": "SELECT 1 FROM dual" } }
    });
    let call_request = |session_id: &str, header: Option<&str>| {
        let mut headers = vec![
            ("host".to_owned(), "127.0.0.1".to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
            (
                "accept".to_owned(),
                "application/json, text/event-stream".to_owned(),
            ),
            ("mcp-session-id".to_owned(), session_id.to_owned()),
        ];
        if let Some(header) = header {
            headers.push(("mcp-protocol-version".to_owned(), header.to_owned()));
        }
        HttpRequest::new("POST", MCP_PATH, headers, call.to_string().into_bytes())
    };

    // A 2025-11-25 session: the header is REQUIRED after initialize.
    let modern = session_for("2025-11-25");
    let missing = handle_http_request(&scope_echo_server(), &cfg, call_request(&modern, None));
    assert_eq!(missing.status, 400);
    let body = response_json(&missing);
    assert_eq!(
        body["error"],
        serde_json::json!("missing_protocol_version_header")
    );
    assert_eq!(body["negotiated"], serde_json::json!("2025-11-25"));
    let with_header = handle_http_request(
        &scope_echo_server(),
        &cfg,
        call_request(&modern, Some("2025-11-25")),
    );
    assert_eq!(with_header.status, 200, "header satisfies the requirement");

    // A 2025-03-26 session keeps the pre-2025-06-18 leniency.
    let legacy = session_for("2025-03-26");
    let lenient = handle_http_request(&scope_echo_server(), &cfg, call_request(&legacy, None));
    assert_eq!(
        lenient.status, 200,
        "older-negotiated sessions are not retroactively held to the header requirement"
    );

    // Re-initialize on a live session is a lifecycle violation.
    let reinit = HttpRequest::new(
        "POST",
        MCP_PATH,
        [
            ("host", "127.0.0.1"),
            ("content-type", "application/json"),
            ("accept", "application/json, text/event-stream"),
            ("mcp-session-id", modern.as_str()),
        ],
        init_body().to_string().into_bytes(),
    );
    let rejected = handle_http_request(&test_server(), &cfg, reinit);
    assert_eq!(rejected.status, 400);
    assert_eq!(
        response_json(&rejected)["error"],
        serde_json::json!("session_already_initialized")
    );

    // An initialize with a STALE/unknown session id still starts fresh.
    let fresh = HttpRequest::new(
        "POST",
        MCP_PATH,
        [
            ("host", "127.0.0.1"),
            ("content-type", "application/json"),
            ("accept", "application/json, text/event-stream"),
            ("mcp-session-id", "00000000-0000-4000-8000-deadbeefdead"),
        ],
        init_body().to_string().into_bytes(),
    );
    let fresh = handle_http_request(&test_server(), &cfg, fresh);
    assert_eq!(
        fresh.status, 200,
        "stale session id does not block a new initialize"
    );
    assert!(fresh.header("mcp-session-id").is_some());
}

#[test]
fn rejected_initialize_does_not_allocate_stateful_session_state() {
    let sessions = Arc::new(HttpSessionStore::default());
    let results = Arc::new(HttpResultStore::new());
    let cfg = HttpTransportConfig {
        stateful: true,
        session_store: Some(Arc::clone(&sessions)),
        result_store: Some(Arc::clone(&results)),
        ..Default::default()
    };
    for rejected in [
        serde_json::json!({
            "jsonrpc": "1.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-11-25" }
        }),
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": []
        }),
    ] {
        let response = handle_http_request(&test_server(), &cfg, post(&rejected));

        assert!(
            String::from_utf8_lossy(&response.body).contains("\"error\""),
            "rejected initialize response must retain its JSON-RPC error"
        );
        assert_eq!(response.header("mcp-session-id"), None);
        assert_eq!(response.header("set-cookie"), None);
        assert_eq!(sessions.len(), 0);
        assert_eq!(results.session_count(), 0);
    }

    let parse_error = HttpRequest::new(
        "POST",
        MCP_PATH,
        [
            ("host", "127.0.0.1"),
            ("content-type", "application/json"),
            ("accept", "application/json, text/event-stream"),
        ],
        b"{".to_vec(),
    );
    let response = handle_http_request(&test_server(), &cfg, parse_error);
    assert_eq!(response.header("mcp-session-id"), None);
    assert_eq!(response.header("set-cookie"), None);
    assert_eq!(sessions.len(), 0);
    assert_eq!(results.session_count(), 0);
}

#[test]
fn stateful_session_caps_are_atomic_per_principal_and_global_and_release_on_delete() {
    let sessions = Arc::new(HttpSessionStore::with_limits_for_test(2, 1));
    let results = Arc::new(HttpResultStore::new());
    let cfg = HttpTransportConfig {
        stateful: true,
        session_store: Some(Arc::clone(&sessions)),
        result_store: Some(Arc::clone(&results)),
        ..Default::default()
    };
    let initialize = |principal: &str| {
        handle_mcp_post(
            &test_server(),
            &cfg,
            &post(&init_body()),
            None,
            Some(principal),
        )
    };

    let alice = initialize("oauth:alice@example.invalid");
    let alice_session = alice
        .header("mcp-session-id")
        .expect("first principal admitted")
        .to_owned();
    assert_eq!(sessions.len(), 1);
    assert_eq!(results.session_count(), 1);

    let same_principal = initialize("oauth:alice@example.invalid");
    assert_eq!(same_principal.status, 429);
    assert_eq!(same_principal.header("mcp-session-id"), None);
    assert_eq!(same_principal.header("set-cookie"), None);
    let same_body = String::from_utf8_lossy(&same_principal.body);
    assert!(same_body.contains("AT_CAPACITY"));
    assert!(same_body.contains("stateful_sessions_principal"));
    assert!(!same_body.contains("alice@example.invalid"));
    assert_eq!(sessions.len(), 1);
    assert_eq!(results.session_count(), 1);

    let bob = initialize("oauth:bob@example.invalid");
    assert!(bob.header("mcp-session-id").is_some());
    let global = initialize("oauth:carol@example.invalid");
    assert_eq!(global.status, 429);
    assert!(String::from_utf8_lossy(&global.body).contains("stateful_sessions_global"));
    assert_eq!(sessions.len(), 2);
    assert_eq!(results.session_count(), 2);

    let delete = HttpRequest::new(
        "DELETE",
        MCP_PATH,
        [
            ("host", "127.0.0.1"),
            ("mcp-session-id", alice_session.as_str()),
        ],
        Vec::new(),
    );
    assert_eq!(
        handle_mcp_delete(&test_server(), &cfg, &delete, "oauth:alice@example.invalid",).status,
        202
    );
    assert_eq!(sessions.len(), 1);
    assert_eq!(results.session_count(), 1);
    assert!(
        initialize("oauth:alice@example.invalid")
            .header("mcp-session-id")
            .is_some(),
        "DELETE releases both per-principal and global capacity"
    );
    assert_eq!(sessions.len(), 2);
    assert_eq!(results.session_count(), 2);
}

#[test]
fn stateful_initialize_storm_cannot_exceed_registry_cardinality() {
    let sessions = Arc::new(HttpSessionStore::with_limits_for_test(4, 2));
    let results = Arc::new(HttpResultStore::new());
    let cfg = HttpTransportConfig {
        stateful: true,
        session_store: Some(Arc::clone(&sessions)),
        result_store: Some(Arc::clone(&results)),
        ..Default::default()
    };

    for index in 0..100 {
        let principal = format!("oauth:storm-{index}@example.invalid");
        let _ = handle_mcp_post(
            &test_server(),
            &cfg,
            &post(&init_body()),
            None,
            Some(&principal),
        );
    }

    assert_eq!(sessions.len(), 4);
    assert_eq!(results.session_count(), 4);
}

fn big_result_http_server(payload_bytes: usize, ceiling: usize) -> OracleMcpServer {
    let report = CapabilitiesReport::new(
        "0.1.0",
        vec![],
        OperatingLevel::ReadOnly,
        FeatureTiers {
            live_db: false,
            engine: true,
            http_transport: true,
        },
    );
    OracleMcpServer::new(
        "0.1.0",
        ToolRegistry::new(),
        report,
        Arc::new(BigResultDispatch { payload_bytes }),
    )
    .with_response_byte_budget(crate::response_budget::ResponseByteBudget::new(ceiling, 0))
}

// QA100 `.116`: an oversized tool response on the stateless JSON HTTP path is
// refused with the bounded typed error, and the serialized wire body stays
// within the ceiling.
#[test]
fn stateless_json_oversized_tool_response_is_refused_with_bounded_error() {
    let cfg = HttpTransportConfig {
        json_response: true,
        stateful: false,
        ..Default::default()
    };
    let server = big_result_http_server(16_384, 4_096);
    let call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": { "name": "big_tool", "arguments": {} }
    });
    let response = handle_http_request(&server, &cfg, post(&call));
    assert_eq!(response.status, 200);
    let body = response_json(&response);
    assert!(
        body.get("result").is_none(),
        "the oversized payload is not delivered"
    );
    assert_eq!(body["id"], serde_json::json!(7), "id is preserved");
    assert_eq!(
        body["error"]["data"]["reason"],
        serde_json::json!("response_too_large")
    );
    assert!(
        response.body.len() <= 4_096,
        "the refused response body ({} bytes) stays within the whole-response ceiling",
        response.body.len()
    );
    assert!(
        !String::from_utf8_lossy(&response.body).contains(&"Q".repeat(64)),
        "the oversized blob never reaches the wire"
    );
}

// QA100 `.116`: on the stateful SSE path, an oversized tool response is refused
// with the bounded typed error BEFORE replay insertion — the replay store never
// retains the oversized payload, only the small bounded error.
#[test]
fn stateful_sse_oversized_tool_response_is_refused_before_replay_insertion() {
    let result_store = Arc::new(HttpResultStore::new());
    let cfg = HttpTransportConfig {
        stateful: true,
        session_store: Some(Arc::new(HttpSessionStore::default())),
        result_store: Some(Arc::clone(&result_store)),
        ..Default::default()
    };
    let server = big_result_http_server(64_000, 4_096);
    let init = handle_http_request(&server, &cfg, post(&init_body()));
    let session_id = init
        .header("mcp-session-id")
        .expect("stateful init session id")
        .to_owned();

    let call = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": { "name": "big_tool", "arguments": {} }
    });
    let call_request = HttpRequest::new(
        "POST",
        MCP_PATH,
        [
            ("host", "127.0.0.1"),
            ("content-type", "application/json"),
            ("accept", "application/json, text/event-stream"),
            ("mcp-session-id", session_id.as_str()),
            ("mcp-protocol-version", "2025-11-25"),
        ],
        call.to_string().into_bytes(),
    );
    let response = handle_http_request(&server, &cfg, call_request);
    assert_eq!(response.status, 200);
    assert_eq!(response.header("content-type"), Some("text/event-stream"));

    let events = sse_json_events(&response);
    let refused = events
        .iter()
        .find(|event| event["id"] == serde_json::json!(11))
        .expect("the SSE stream carries the tool response frame");
    assert!(refused.get("result").is_none());
    assert_eq!(
        refused["error"]["data"]["reason"],
        serde_json::json!("response_too_large")
    );
    assert!(
        !String::from_utf8_lossy(&response.body).contains(&"Q".repeat(64)),
        "the oversized blob is not framed onto the SSE wire"
    );

    // The replay store retained only the bounded error, never the oversized
    // payload: total retained bytes are far below the oversized payload size.
    let (retained_total, sessions) = result_store.retained_bytes_for_test();
    assert!(
        retained_total < 4_096,
        "replay retained only the bounded error ({retained_total} bytes), not the oversized payload"
    );
    assert!(
        sessions.iter().all(|(_, bytes)| *bytes < 4_096),
        "no session retained the oversized payload"
    );

    // Replaying the buffered result serves the bounded error, not the payload.
    let replay = handle_http_request(
        &server,
        &cfg,
        HttpRequest::new(
            "GET",
            "/mcp?cursor=0",
            [
                ("host", "127.0.0.1"),
                ("accept", "text/event-stream"),
                ("mcp-session-id", session_id.as_str()),
            ],
            Vec::new(),
        ),
    );
    assert_eq!(replay.status, 200);
    let replay_body = String::from_utf8_lossy(&replay.body);
    assert!(replay_body.contains("response_too_large"));
    assert!(!replay_body.contains(&"Q".repeat(64)));
}

struct StaticReadinessProbe(bool);

impl ReadinessProbe for StaticReadinessProbe {
    fn is_db_reachable(&self) -> bool {
        self.0
    }
}

#[derive(Debug)]
struct StaticLaneLifecycle {
    lanes: Vec<HttpLaneSnapshot>,
}

impl StaticLaneLifecycle {
    fn one_lane() -> Self {
        Self {
            lanes: vec![HttpLaneSnapshot {
                lane_id: "lane-a".to_owned(),
                generation: 7,
                status: "active",
                subject_id_hash: "subject-sha256:abc".to_owned(),
            }],
        }
    }

    fn with_lanes(lane_ids: &[&str]) -> Self {
        Self {
            lanes: lane_ids
                .iter()
                .enumerate()
                .map(|(i, lane_id)| HttpLaneSnapshot {
                    lane_id: (*lane_id).to_owned(),
                    generation: 7,
                    status: "active",
                    subject_id_hash: format!("subject-sha256:{i}"),
                })
                .collect(),
        }
    }

    fn one_lane_at_generation(lane_id: &str, generation: u64) -> Self {
        Self {
            lanes: vec![HttpLaneSnapshot {
                lane_id: lane_id.to_owned(),
                generation,
                status: "active",
                subject_id_hash: "subject-sha256:abc".to_owned(),
            }],
        }
    }
}

impl HttpSessionLifecycle for StaticLaneLifecycle {
    fn close_session(&self, _session_id: &str, _principal_key: &str) -> bool {
        false
    }

    fn active_lanes(&self) -> Vec<HttpLaneSnapshot> {
        self.lanes.clone()
    }

    fn lane_binding(&self, lane_id: &str) -> Option<HttpLaneBinding> {
        self.lanes
            .iter()
            .find(|lane| lane.lane_id == lane_id)
            .map(|lane| HttpLaneBinding {
                lane_id: lane.lane_id.clone(),
                mcp_session_id: format!("mcp-session:{}", lane.lane_id),
                principal_key: format!("principal:{}", lane.subject_id_hash),
                generation: lane.generation,
            })
    }

    fn capacity_snapshot(&self, scope: &str, subject: &str) -> Option<CapacitySnapshot> {
        Some(crate::admission::AdmissionController::n4_stateful_defaults().snapshot(scope, subject))
    }
}

/// Lane registry that records every close call so a test can prove the operator
/// cancel route terminated the right lane with the right reason.
#[derive(Debug, Default)]
struct CancelRecordingLifecycle {
    closed: parking_lot::Mutex<Vec<(String, String, DispatchCloseReason)>>,
}

impl HttpSessionLifecycle for CancelRecordingLifecycle {
    fn close_session(&self, session_id: &str, principal_key: &str) -> bool {
        self.close_session_with_reason(
            session_id,
            principal_key,
            DispatchCloseReason::SessionDelete,
        )
    }

    fn close_session_with_reason(
        &self,
        session_id: &str,
        principal_key: &str,
        reason: DispatchCloseReason,
    ) -> bool {
        self.closed
            .lock()
            .push((session_id.to_owned(), principal_key.to_owned(), reason));
        true
    }

    fn active_lanes(&self) -> Vec<HttpLaneSnapshot> {
        vec![HttpLaneSnapshot {
            lane_id: "lane-a".to_owned(),
            generation: 7,
            status: "active",
            subject_id_hash: "subject-sha256:abc".to_owned(),
        }]
    }

    fn lane_binding(&self, lane_id: &str) -> Option<HttpLaneBinding> {
        (lane_id == "lane-a").then(|| HttpLaneBinding {
            lane_id: "lane-a".to_owned(),
            mcp_session_id: "mcp-session:lane-a".to_owned(),
            principal_key: "principal:subject-sha256:abc".to_owned(),
            generation: 7,
        })
    }

    fn close_lane_with_reason(
        &self,
        lane_id: &str,
        expected_generation: u64,
        reason: DispatchCloseReason,
        session_store: Option<&HttpSessionStore>,
        result_store: Option<&HttpResultStore>,
    ) -> HttpLaneCloseResult {
        if lane_id != "lane-a" {
            return HttpLaneCloseResult::NotFound;
        }
        if expected_generation != 7 {
            return HttpLaneCloseResult::GenerationMismatch {
                active_generation: 7,
            };
        }
        let binding = self
            .lane_binding(lane_id)
            .expect("known test lane has a binding");
        if let Some(store) = session_store {
            store.remove(&binding.mcp_session_id);
        }
        if let Some(store) = result_store {
            store.remove_session(&binding.mcp_session_id);
        }
        self.closed.lock().push((
            binding.mcp_session_id.clone(),
            binding.principal_key.clone(),
            reason,
        ));
        HttpLaneCloseResult::Closed(binding)
    }
}

#[test]
fn operator_lane_cancel_invalidates_the_mcp_session_and_replay_buffer() {
    // QA100 .91: an operator lane kill must invalidate the WHOLE MCP session,
    // not just close the lane. Before this fix the session id stayed resolvable
    // in the session store and its buffered stream results remained replayable
    // after an operator "kill".
    let session_id = "mcp-session:lane-a";
    let sessions = Arc::new(HttpSessionStore::default());
    sessions.insert(
        session_id.to_owned(),
        "principal:subject-sha256:abc".to_owned(),
        "2025-06-18".to_owned(),
    );
    let results = Arc::new(HttpResultStore::new());
    results.ensure_session(session_id);
    results.append_response(session_id, serde_json::json!({ "ok": true }));
    assert_eq!(results.session_count(), 1);

    let (auditor, _sink) = operator_auditor();
    let lifecycle = Arc::new(CancelRecordingLifecycle::default());
    let cfg = HttpTransportConfig {
        stateful: true,
        operator_auditor: Some(auditor),
        session_store: Some(Arc::clone(&sessions)),
        result_store: Some(Arc::clone(&results)),
        session_lifecycle: Some(Arc::clone(&lifecycle) as Arc<dyn HttpSessionLifecycle>),
        ..Default::default()
    };
    let cancel = HttpRequest::new(
        "POST",
        "/operator/v1/lanes/cancel",
        [
            ("host", "127.0.0.1"),
            ("content-type", "application/json"),
            ("accept", "application/json"),
        ],
        serde_json::json!({ "lane_id": "lane-a", "lane_generation": 7 })
            .to_string()
            .into_bytes(),
    )
    .with_peer_loopback(true);

    let ok = handle_http_request(&test_server(), &cfg, cancel);
    assert_eq!(ok.status, 200);
    assert_eq!(
        response_json(&ok)["data"]["terminated"],
        serde_json::json!(true)
    );

    // The lane close still happened, and the MCP session is now fully invalid:
    // the session store dropped it and its replay buffer is gone.
    assert_eq!(lifecycle.closed.lock().len(), 1);
    assert!(
        !sessions.remove(session_id),
        "operator cancel must have already removed the HTTP session"
    );
    assert_eq!(
        results.session_count(),
        0,
        "operator cancel must drop the session's stream replay buffer"
    );
    assert!(
        results
            .append_response_if_session(session_id, serde_json::json!({ "late": true }))
            .is_none(),
        "no stream result can be appended to a cancelled session"
    );
}

#[test]
fn operator_lane_cancel_is_operator_gated_and_audited() {
    let (auditor, sink) = operator_auditor();
    let lifecycle = Arc::new(CancelRecordingLifecycle::default());
    let cfg = HttpTransportConfig {
        stateful: true,
        operator_auditor: Some(auditor),
        session_lifecycle: Some(Arc::clone(&lifecycle) as Arc<dyn HttpSessionLifecycle>),
        ..Default::default()
    };
    let cancel_request = |peer_loopback: bool, lane_id: &str| {
        HttpRequest::new(
            "POST",
            "/operator/v1/lanes/cancel",
            [
                ("host", "127.0.0.1"),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            serde_json::json!({ "lane_id": lane_id, "lane_generation": 7 })
                .to_string()
                .into_bytes(),
        )
        .with_peer_loopback(peer_loopback)
    };

    // Unauthorized: not the loopback owner and no operator principal. The
    // request is refused by OperatorAuthorityPolicy::authorize before dispatch,
    // so no lane is terminated and nothing is audited as an allowed action.
    let refused = handle_http_request(&test_server(), &cfg, cancel_request(false, "lane-a"));
    assert_eq!(refused.status, 403);
    assert_eq!(
        response_json(&refused)["error"],
        serde_json::json!("operator_authority_required")
    );
    assert!(
        lifecycle.closed.lock().is_empty(),
        "unauthorized cancel must not terminate any lane"
    );
    assert!(
        sink.records().is_empty(),
        "unauthorized cancel must not append an allowed operator audit entry"
    );

    // Authorized loopback operator: terminates the resolved lane, fail-closed,
    // recorded in the operator audit hash-chain.
    let ok = handle_http_request(&test_server(), &cfg, cancel_request(true, "lane-a"));
    assert_eq!(ok.status, 200);
    let body = response_json(&ok);
    assert_eq!(body["data"]["status"], serde_json::json!("terminated"));
    assert_eq!(body["data"]["terminated"], serde_json::json!(true));
    assert_eq!(body["data"]["lane_id"], serde_json::json!("lane-a"));
    assert_eq!(body["data"]["lane_generation"], serde_json::json!(7));
    assert_eq!(body["data"]["reason"], serde_json::json!("operator_cancel"));

    {
        let closed = lifecycle.closed.lock();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].0, "mcp-session:lane-a");
        assert_eq!(closed[0].1, "principal:subject-sha256:abc");
        assert_eq!(closed[0].2, DispatchCloseReason::OperatorCancel);
    }

    let records = sink.records();
    assert_operator_audit_pair(&records, AuditDecision::Allowed, AuditOutcome::Succeeded);
    assert_eq!(
        records[0].sql_preview,
        "<sql text redacted; see sql_sha256>"
    );
    assert_eq!(
        records[0].sql_sha256,
        oraclemcp_audit::sha256_hex(b"POST /operator/v1/lanes/cancel")
    );

    // Unknown lane id: 404, no termination.
    let unknown = handle_http_request(&test_server(), &cfg, cancel_request(true, "lane-z"));
    assert_eq!(unknown.status, 404);
    assert_eq!(
        response_json(&unknown)["data"]["error"],
        serde_json::json!("operator_lane_not_found")
    );
    assert_eq!(
        lifecycle.closed.lock().len(),
        1,
        "unknown lane must not terminate anything"
    );
    let records = sink.records();
    assert_eq!(records.len(), 4);
    assert_operator_audit_pair(&records[2..], AuditDecision::Blocked, AuditOutcome::Failed);
}

#[test]
fn operator_lane_cancel_rejects_missing_or_stale_generation_without_side_effects() {
    let (auditor, _sink) = operator_auditor();
    let lifecycle = Arc::new(CancelRecordingLifecycle::default());
    let cfg = HttpTransportConfig {
        stateful: true,
        operator_auditor: Some(auditor),
        session_lifecycle: Some(Arc::clone(&lifecycle) as Arc<dyn HttpSessionLifecycle>),
        ..Default::default()
    };
    let cancel_request = |body: Value| {
        operator_json_post("/operator/v1/lanes/cancel", &body).with_peer_loopback(true)
    };

    let missing = handle_http_request(
        &test_server(),
        &cfg,
        cancel_request(serde_json::json!({ "lane_id": "lane-a" })),
    );
    assert_eq!(missing.status, 400);
    assert_eq!(
        response_json(&missing)["data"]["error"],
        serde_json::json!("operator_lane_generation_required")
    );

    let stale = handle_http_request(
        &test_server(),
        &cfg,
        cancel_request(serde_json::json!({
            "lane_id": "lane-a",
            "lane_generation": 6
        })),
    );
    assert_eq!(stale.status, 409);
    assert_eq!(
        response_json(&stale)["data"]["error"],
        serde_json::json!("operator_lane_generation_mismatch")
    );
    assert!(
        lifecycle.closed.lock().is_empty(),
        "missing or stale lane generations must not terminate the active lane"
    );
}

#[test]
fn operator_dispatch_cancellation_is_terminal_failure_with_cancel_evidence() {
    let (auditor, sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        ..Default::default()
    };
    let response = handle_http_request(
        &cancelled_server(),
        &cfg,
        operator_json_post(
            "/operator/v1/actions/execute",
            &serde_json::json!({
                "idempotency_key": "cancelled-operator-action",
                "tool": "oracle_query",
                "arguments": { "sql": "SELECT 1 FROM dual" }
            }),
        ),
    );

    assert_eq!(response.status, 499);
    assert_eq!(
        response_json(&response)["outcome"],
        serde_json::json!("cancelled")
    );
    let records = sink.records();
    assert_operator_audit_pair(&records, AuditDecision::Allowed, AuditOutcome::Failed);
    assert_eq!(
        records[1].cancel,
        Some(AuditCancel::new(
            "Transport",
            "operator_request_cancelled_before_terminal_result"
        ))
    );

    let panicked = handle_http_request(
        &panicked_server(),
        &cfg,
        operator_json_post(
            "/operator/v1/actions/execute",
            &serde_json::json!({
                "idempotency_key": "panicked-operator-action",
                "tool": "oracle_query",
                "arguments": { "sql": "SELECT 1 FROM dual" }
            }),
        ),
    );
    assert_eq!(panicked.status, 500);
    assert_eq!(
        response_json(&panicked)["outcome"],
        serde_json::json!("panicked")
    );
    let records = sink.records();
    assert_eq!(records.len(), 4);
    assert_operator_audit_pair(&records[2..], AuditDecision::Allowed, AuditOutcome::Failed);
    assert_eq!(records[3].cancel, None);
}

#[test]
fn terminal_audit_failure_surfaces_indeterminate_after_control_side_effect() {
    let (auditor, sink) = terminal_failing_operator_auditor();
    let lifecycle = Arc::new(CancelRecordingLifecycle::default());
    let cfg = HttpTransportConfig {
        stateful: true,
        operator_auditor: Some(auditor),
        session_lifecycle: Some(Arc::clone(&lifecycle) as Arc<dyn HttpSessionLifecycle>),
        ..Default::default()
    };
    let response = handle_http_request(
        &test_server(),
        &cfg,
        operator_json_post(
            "/operator/v1/lanes/cancel",
            &serde_json::json!({ "lane_id": "lane-a", "lane_generation": 7 }),
        ),
    );

    assert_eq!(response.status, 500);
    let body = response_json(&response);
    assert_eq!(
        body["error"],
        serde_json::json!("operator_terminal_audit_failed")
    );
    assert_eq!(body["outcome"], serde_json::json!("indeterminate"));
    assert_eq!(body["side_effects"], serde_json::json!("may_have_occurred"));
    assert_eq!(body["original_http_status"], serde_json::json!(200));
    assert!(body["request_sha256"].as_str().is_some_and(|value| {
        value.starts_with("sha256:") && value.len() == "sha256:".len() + 64
    }));
    assert_eq!(
        lifecycle.closed.lock().len(),
        1,
        "the response must not falsely claim rollback after the side effect"
    );
    let records = sink.records.lock().clone();
    assert_eq!(records.len(), 1, "only the durable Pending record exists");
    assert_eq!(records[0].outcome, AuditOutcome::Pending);
    assert_eq!(body["pending_audit_seq"], serde_json::json!(records[0].seq));
}

fn classifier_ladder_draft(
    tool: &str,
    sql: &str,
    danger: &str,
    decision: AuditDecision,
    outcome: AuditOutcome,
) -> AuditEntryDraft {
    AuditEntryDraft {
        subject: AuditSubject::new("operator", "human@example.test").with_authn_method("loopback"),
        db_evidence: None,
        cancel: None,
        result_masking: None,
        tool: tool.to_owned(),
        sql: sql.to_owned(),
        danger_level: danger.to_owned(),
        decision,
        rows_affected: None,
        outcome,
    }
}

/// Write a self-lane audit fixture that carries one statement per ladder verdict
/// plus an `operator_api` meta entry (which the ladder must skip).
fn write_classifier_ladder_fixture(name: &str) -> PathBuf {
    let key = oraclemcp_audit::SigningKey::new(
        "ladder-test",
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .expect("valid test key");
    let drafts = [
        classifier_ladder_draft(
            "oracle_query",
            "SELECT * FROM dual",
            "READ_ONLY",
            AuditDecision::Allowed,
            AuditOutcome::Succeeded,
        ),
        classifier_ladder_draft(
            "oracle_execute",
            "UPDATE accounts SET flag=:1 WHERE id=:2",
            "READ_WRITE",
            AuditDecision::StepUpRequired,
            AuditOutcome::Pending,
        ),
        classifier_ladder_draft(
            "oracle_execute",
            "DROP TABLE accounts",
            "DDL",
            AuditDecision::Blocked,
            AuditOutcome::Failed,
        ),
        classifier_ladder_draft(
            "operator_api",
            "GET /operator/v1/health",
            "OPERATOR",
            AuditDecision::Allowed,
            AuditOutcome::Succeeded,
        ),
    ];
    let mut previous_hash = GENESIS_HASH.to_owned();
    let records: Vec<AuditRecord> = drafts
        .iter()
        .enumerate()
        .map(|(index, draft)| {
            let record = AuditRecord::chained_signed(
                draft,
                u64::try_from(index + 1).expect("fixture index fits u64"),
                &previous_hash,
                format!("2026-06-30T12:00:0{index}Z"),
                &key,
            );
            previous_hash = record.entry_hash.clone();
            record
        })
        .collect();
    let path = audit_tail_fixture_path(name);
    let mut file = std::fs::File::create(&path).expect("create classifier ladder fixture");
    for record in &records {
        let value = serde_json::to_value(record).expect("serialize ladder fixture");
        writeln!(file, "{value}").expect("write ladder fixture line");
    }
    path
}

#[test]
fn operator_events_stream_classifier_verdicts_for_ladder() {
    let path = write_classifier_ladder_fixture("verdicts");
    let (auditor, _sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        operator_audit_tail_path: Some(path),
        session_lifecycle: Some(Arc::new(StaticLaneLifecycle::one_lane())),
        ..Default::default()
    };

    let events = handle_http_request(
        &test_server(),
        &cfg,
        HttpRequest::new(
            "GET",
            "/operator/v1/events",
            [("host", "127.0.0.1"), ("accept", "text/event-stream")],
            Vec::new(),
        )
        .with_peer_loopback(true),
    );
    assert_eq!(events.status, 200);

    let snapshot = sse_json_events(&events)[0].clone();
    let classifier = &snapshot["data"]["classifier"];
    assert_eq!(classifier["source"], serde_json::json!("self_lane"));
    let verdicts = classifier["verdicts"]
        .as_array()
        .expect("classifier verdicts array");
    // Three classified statements are surfaced; the operator_api meta entry is
    // not a classified statement, so the ladder skips it.
    assert_eq!(verdicts.len(), 3);

    let mapped: Vec<(String, String, String)> = verdicts
        .iter()
        .map(|verdict| {
            (
                verdict["decision"].as_str().expect("decision").to_owned(),
                verdict["verdict"].as_str().expect("verdict").to_owned(),
                verdict["ladder"].as_str().expect("ladder").to_owned(),
            )
        })
        .collect();
    assert!(mapped.contains(&("ALLOWED".to_owned(), "PASS".to_owned(), "PASS".to_owned())));
    assert!(mapped.contains(&(
        "STEP_UP_REQUIRED".to_owned(),
        "HOLD".to_owned(),
        "HOLD-FOR-GO".to_owned()
    )));
    assert!(mapped.contains(&(
        "BLOCKED".to_owned(),
        "REFUSED".to_owned(),
        "REFUSED-exceeds-ceiling".to_owned()
    )));
    assert!(
        verdicts
            .iter()
            .all(|verdict| verdict["tool"] != serde_json::json!("operator_api")),
        "operator_api meta entries must not appear on the classifier ladder"
    );

    // The ladder is derived from the redacted tail: no SQL text leaks onto the
    // stream, only the sha256 fingerprint.
    let rendered = classifier.to_string();
    assert!(
        !rendered.contains("DROP TABLE") && !rendered.contains("SELECT"),
        "classifier verdict stream must not carry SQL text"
    );
    assert!(
        verdicts[0]["sql_sha256"]
            .as_str()
            .expect("sql fingerprint")
            .starts_with("sha256:")
    );
}

// E4 (bead oraclemcp-eng-program-bp8ia.6.4): "no green-for-blocked rendering
// anywhere". `classifier_verdict_from_record` is the map from a raw audit
// `decision` string to the CLASSIFIER-LIVE ladder the dashboard renders. Its
// match arm falls through to `_ => return None` for anything it does not
// recognize, which drops the record from the ladder entirely rather than
// defaulting it to a verdict. This test pins that default: an unrecognized,
// empty, or case-mismatched decision NEVER becomes `"PASS"` (or any verdict) —
// it is silently absent, exactly like the `operator_api` meta-entry filter
// just above it, not silently affirmed.
#[test]
fn classifier_verdict_never_defaults_an_unrecognized_decision_to_pass() {
    for decision in [
        "", "UNKNOWN", "allowed", // lowercase: the real field is emitted upper-case; a
        // case mismatch must not be treated as a match.
        "ALLOWED ", // trailing whitespace: not an exact match either.
        "PENDING", "ERROR",
    ] {
        let record = serde_json::json!({
            "tool": "oracle_query",
            "decision": decision,
            "seq": 1,
        });
        assert_eq!(
            classifier_verdict_from_record(&record),
            None,
            "decision {decision:?} must never be surfaced as a verdict, let alone PASS"
        );
    }

    // Sanity check on the same helper: the one decision that legitimately
    // means "admitted" really does map to PASS, so the assertions above are
    // proving an absence, not a helper that always returns None.
    let allowed = serde_json::json!({
        "tool": "oracle_query",
        "decision": "ALLOWED",
        "seq": 2,
    });
    let verdict = classifier_verdict_from_record(&allowed).expect("ALLOWED must produce a verdict");
    assert_eq!(verdict["verdict"], serde_json::json!("PASS"));

    // A record with no `decision` field at all (defaults to "" via
    // `unwrap_or_default`) must take the same fail-closed path as an
    // explicitly empty string, never PASS.
    let no_decision = serde_json::json!({ "tool": "oracle_query", "seq": 3 });
    assert_eq!(classifier_verdict_from_record(&no_decision), None);
}

#[test]
fn operator_v1_serves_schema_health_events_and_action_mapping() {
    let (auditor, sink) = operator_auditor();
    let health = oraclemcp_telemetry::HealthState::new(env!("CARGO_PKG_VERSION"));
    health.set_ready(true);
    let metrics = Arc::new(oraclemcp_telemetry::Metrics::new());
    metrics.record_request("oracle_query", "ok");
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        session_lifecycle: Some(Arc::new(StaticLaneLifecycle::one_lane())),
        observability: ObservabilityState {
            health: Some(health),
            metrics: Some(metrics),
            readiness_probe: Some(Arc::new(StaticReadinessProbe(true))),
        },
        ..Default::default()
    };

    let schema = handle_http_request(
        &test_server(),
        &cfg,
        HttpRequest::new(
            "GET",
            "/operator/v1/schema",
            [("host", "127.0.0.1"), ("accept", "application/json")],
            Vec::new(),
        )
        .with_peer_loopback(true),
    );
    assert_eq!(schema.status, 200);
    let schema_body = response_json(&schema);
    assert_eq!(
        schema_body["x-oraclemcp-protocol-version"],
        serde_json::json!("operator.v1")
    );
    assert!(
        schema_body["routes"]
            .as_array()
            .expect("routes")
            .iter()
            .any(|route| route["path"] == "/operator/v1/actions/preview")
    );
    assert!(
        schema_body["routes"]
            .as_array()
            .expect("routes")
            .iter()
            .any(|route| route["path"] == "/operator/v1/ci-lanes")
    );

    let health_response = handle_http_request(
        &test_server(),
        &cfg,
        HttpRequest::new(
            "GET",
            "/operator/v1/health",
            [("host", "127.0.0.1"), ("accept", "application/json")],
            Vec::new(),
        )
        .with_peer_loopback(true),
    );
    assert_eq!(health_response.status, 200);
    let health_body = response_json(&health_response);
    assert_eq!(
        health_body["data"]["readiness"]["status"],
        serde_json::json!("ok")
    );
    assert_eq!(
        health_body["data"]["readiness"]["db_reachable"],
        serde_json::json!(true)
    );

    let metrics_response = handle_http_request(
        &test_server(),
        &cfg,
        HttpRequest::new(
            "GET",
            "/operator/v1/metrics",
            [("host", "127.0.0.1"), ("accept", "application/json")],
            Vec::new(),
        )
        .with_peer_loopback(true),
    );
    assert_eq!(metrics_response.status, 200);
    let metrics_body = response_json(&metrics_response);
    assert_eq!(
        metrics_body["data"]["snapshot"]["active_lanes"],
        serde_json::json!(1)
    );
    assert_eq!(
        metrics_body["data"]["snapshot"]["active_lane_gauges"][0]["lane_id"],
        serde_json::json!("lane-a")
    );
    assert_eq!(
        metrics_body["data"]["snapshot"]["active_lane_gauges"][0]["subject_id_hash"],
        serde_json::json!("subject-sha256:abc")
    );
    assert_eq!(
        metrics_body["data"]["capacity"]["read_pool"]["configured_per_profile"],
        serde_json::json!(16)
    );
    assert_eq!(
        metrics_body["data"]["capacity"]["stateful_lanes"]["configured"]["global"],
        serde_json::json!(64)
    );
    assert_eq!(
        metrics_body["data"]["capacity"]["stateful_lanes"]["effective"]["regular_global_cap"],
        serde_json::json!(64)
    );
    assert_eq!(
        metrics_body["data"]["capacity"]["stateful_lanes"]["reserve"]["operator"],
        serde_json::json!(0)
    );
    assert_eq!(
        metrics_body["data"]["capacity"]["stateful_lanes"]["retry_after_ms"],
        serde_json::json!(250)
    );
    assert_eq!(
        metrics_body["data"]["capacity"]["transport"]["accepted_connection_workers"]["regular_global_cap"],
        serde_json::json!(62)
    );
    assert_eq!(
        metrics_body["data"]["capacity"]["transport"]["sse_subscribers"]["per_subject_cap"],
        serde_json::json!(8)
    );
    assert_eq!(
        metrics_body["data"]["capacity"]["idle_reaping"]["ttl_seconds"],
        serde_json::json!(900)
    );

    let events = handle_http_request(
        &test_server(),
        &cfg,
        HttpRequest::new(
            "GET",
            "/operator/v1/events",
            [("host", "127.0.0.1"), ("accept", "text/event-stream")],
            Vec::new(),
        )
        .with_peer_loopback(true),
    );
    assert_eq!(events.status, 200);
    assert_eq!(events.header("content-type"), Some("text/event-stream"));
    let event = sse_json_events(&events)[0].clone();
    assert_eq!(event["schema_version"], serde_json::json!(1));
    assert_eq!(event["lane_id"], serde_json::json!("operator"));
    assert!(
        event["subject_id_hash"]
            .as_str()
            .expect("subject hash")
            .starts_with("subject-sha256:")
    );

    let action_body = serde_json::json!({
        "tool": "oracle_preview_sql",
        "arguments": { "sql": "SELECT 1 FROM dual" }
    });
    let action = handle_http_request(
        &test_server(),
        &cfg,
        HttpRequest::new(
            "POST",
            "/operator/v1/actions/preview",
            [
                ("host", "127.0.0.1"),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            action_body.to_string().into_bytes(),
        )
        .with_peer_loopback(true),
    );
    assert_eq!(action.status, 200);
    let action_body = response_json(&action);
    assert_eq!(
        action_body["data"]["mcp_tool"],
        serde_json::json!("oracle_preview_sql")
    );
    assert_eq!(
        action_body["data"]["status"],
        serde_json::json!("forwarded")
    );

    let records = sink.records();
    assert!(
        records.len() >= 10,
        "schema, health, metrics, events, and action routes are audited"
    );
    for record in records.iter().take(10) {
        assert_eq!(record.sql_preview, "<sql text redacted; see sql_sha256>");
    }
    for (pair, action) in records.chunks_exact(2).zip([
        "GET /operator/v1/schema",
        "GET /operator/v1/health",
        "GET /operator/v1/metrics",
        "GET /operator/v1/events",
        "POST /operator/v1/actions/preview",
    ]) {
        assert_operator_audit_pair(pair, AuditDecision::Allowed, AuditOutcome::Succeeded);
        assert_eq!(
            pair[0].sql_sha256,
            oraclemcp_audit::sha256_hex(action.as_bytes())
        );
    }
}

#[test]
fn operator_events_reject_an_inactive_lane_id() {
    // QA100 .24: a specific lane_id must name an active lane; the default
    // aggregate stream is always valid; a bogus lane is refused so a caller
    // cannot mint unbounded distinct streams from attacker-chosen lane ids.
    let (auditor, _sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        operator_events: Arc::new(OperatorEventStore::new()),
        session_lifecycle: Some(Arc::new(StaticLaneLifecycle::with_lanes(&["lane-a"]))),
        ..Default::default()
    };
    let get = |target: &'static str| {
        HttpRequest::new(
            "GET",
            target,
            [("host", "127.0.0.1"), ("accept", "text/event-stream")],
            Vec::new(),
        )
        .with_peer_loopback(true)
    };
    assert_eq!(
        handle_http_request(
            &test_server(),
            &cfg,
            get("/operator/v1/events?lane_id=lane-a&lane_generation=7")
        )
        .status,
        200,
        "an active lane is served"
    );
    assert_eq!(
        handle_http_request(&test_server(), &cfg, get("/operator/v1/events")).status,
        200,
        "the default aggregate stream is always served"
    );
    let refused = handle_http_request(
        &test_server(),
        &cfg,
        get("/operator/v1/events?lane_id=lane-nope&lane_generation=7"),
    );
    assert_eq!(refused.status, 404);
    assert_eq!(
        response_json(&refused)["data"]["error"],
        serde_json::json!("operator_lane_not_active")
    );

    let missing_generation = handle_http_request(
        &test_server(),
        &cfg,
        get("/operator/v1/events?lane_id=lane-a"),
    );
    assert_eq!(missing_generation.status, 400);
    assert_eq!(
        response_json(&missing_generation)["data"]["error"],
        serde_json::json!("operator_lane_generation_required")
    );
}

#[test]
fn operator_events_do_not_replay_across_lane_generations() {
    let (auditor, _sink) = operator_auditor();
    let store = Arc::new(OperatorEventStore::new());
    let request = |target: &'static str, last_event_id: Option<&'static str>| {
        let mut headers = vec![
            ("host".to_owned(), "127.0.0.1".to_owned()),
            ("accept".to_owned(), "text/event-stream".to_owned()),
        ];
        if let Some(last_event_id) = last_event_id {
            headers.push(("last-event-id".to_owned(), last_event_id.to_owned()));
        }
        HttpRequest::new("GET", target, headers, Vec::new()).with_peer_loopback(true)
    };
    let generation_seven = HttpTransportConfig {
        operator_auditor: Some(Arc::clone(&auditor)),
        operator_events: Arc::clone(&store),
        session_lifecycle: Some(Arc::new(StaticLaneLifecycle::one_lane_at_generation(
            "lane-a", 7,
        ))),
        ..Default::default()
    };
    let first = handle_http_request(
        &test_server(),
        &generation_seven,
        request("/operator/v1/events?lane_id=lane-a&lane_generation=7", None),
    );
    assert_eq!(first.status, 200);
    assert!(String::from_utf8_lossy(&first.body).contains("id: lane-a@7/1"));

    let generation_eight = HttpTransportConfig {
        operator_auditor: Some(auditor),
        operator_events: store,
        session_lifecycle: Some(Arc::new(StaticLaneLifecycle::one_lane_at_generation(
            "lane-a", 8,
        ))),
        ..Default::default()
    };
    let stale_target = handle_http_request(
        &test_server(),
        &generation_eight,
        request("/operator/v1/events?lane_id=lane-a&lane_generation=7", None),
    );
    assert_eq!(stale_target.status, 409);
    assert_eq!(
        response_json(&stale_target)["data"]["error"],
        serde_json::json!("operator_lane_generation_mismatch")
    );

    let fresh = handle_http_request(
        &test_server(),
        &generation_eight,
        request("/operator/v1/events?lane_id=lane-a&lane_generation=8", None),
    );
    assert_eq!(fresh.status, 200);
    let fresh_body = String::from_utf8_lossy(&fresh.body);
    assert!(fresh_body.contains("id: lane-a@8/1"));
    assert!(!fresh_body.contains("lane-a@7/"));

    let stale_cursor = handle_http_request(
        &test_server(),
        &generation_eight,
        request(
            "/operator/v1/events?lane_id=lane-a&lane_generation=8",
            Some("lane-a@7/1"),
        ),
    );
    assert_eq!(stale_cursor.status, 400);
    assert_eq!(
        response_json(&stale_cursor)["data"]["error"],
        serde_json::json!("operator_event_cursor_lane_mismatch")
    );
}

#[test]
fn operator_event_store_caps_the_number_of_streams() {
    // QA100 .24: the store bounds the number of distinct streams; excess ones are
    // LRU-evicted so many lane ids cannot grow memory without limit.
    let store = OperatorEventStore::new();
    for i in 0..(MAX_OPERATOR_EVENT_STREAMS + 50) {
        let target = OperatorEventTarget {
            lane_id: format!("lane-{i}"),
            generation: Some(7),
        };
        let _ = store.append_snapshot_and_resume(
            "subject",
            &target,
            None,
            None,
            false,
            serde_json::json!({ "n": i }),
        );
    }
    assert!(
        store.streams.lock().len() <= MAX_OPERATOR_EVENT_STREAMS,
        "operator event stream count must stay bounded"
    );
}

#[test]
fn operator_events_resume_is_lane_scoped() {
    let (auditor, _sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        operator_events: Arc::new(OperatorEventStore::new()),
        session_lifecycle: Some(Arc::new(StaticLaneLifecycle::with_lanes(&[
            "lane-a", "lane-b",
        ]))),
        ..Default::default()
    };
    let event_request = |target: &'static str, last_event_id: Option<&'static str>| {
        let mut headers = vec![
            ("host".to_owned(), "127.0.0.1".to_owned()),
            ("accept".to_owned(), "text/event-stream".to_owned()),
        ];
        if let Some(last_event_id) = last_event_id {
            headers.push(("last-event-id".to_owned(), last_event_id.to_owned()));
        }
        HttpRequest::new("GET", target, headers, Vec::new()).with_peer_loopback(true)
    };

    let first_a = handle_http_request(
        &test_server(),
        &cfg,
        event_request("/operator/v1/events?lane_id=lane-a&lane_generation=7", None),
    );
    assert_eq!(first_a.status, 200);
    let first_a_body = String::from_utf8(first_a.body).expect("operator SSE utf-8");
    assert!(first_a_body.contains("id: lane-a@7/1"));

    let first_b = handle_http_request(
        &test_server(),
        &cfg,
        event_request("/operator/v1/events?lane_id=lane-b&lane_generation=7", None),
    );
    assert_eq!(first_b.status, 200);
    let first_b_body = String::from_utf8(first_b.body).expect("operator SSE utf-8");
    assert!(first_b_body.contains("id: lane-b@7/1"));

    let replay_a = handle_http_request(
        &test_server(),
        &cfg,
        event_request(
            "/operator/v1/events?lane_id=lane-a&lane_generation=7",
            Some("lane-a@7/1"),
        ),
    );
    assert_eq!(replay_a.status, 200);
    let replay_a_body = String::from_utf8(replay_a.body.clone()).expect("operator SSE utf-8");
    assert!(replay_a_body.contains("id: lane-a@7/2"));
    assert!(
        !replay_a_body.contains("lane-b"),
        "lane-a resume must not replay lane-b events"
    );
    let replayed = sse_json_events(&replay_a);
    assert_eq!(replayed.len(), 1);
    assert_eq!(replayed[0]["event_id"], serde_json::json!("lane-a@7/2"));
    assert_eq!(replayed[0]["lane_id"], serde_json::json!("lane-a"));
    assert_eq!(
        replayed[0]["redaction_level"],
        serde_json::json!("operator_redacted")
    );

    let mismatch = handle_http_request(
        &test_server(),
        &cfg,
        event_request(
            "/operator/v1/events?lane_id=lane-a&lane_generation=7",
            Some("lane-b@7/1"),
        ),
    );
    assert_eq!(mismatch.status, 400);
    assert_eq!(
        response_json(&mismatch)["data"]["error"],
        serde_json::json!("operator_event_cursor_lane_mismatch")
    );

    let subject_a = "operator:subject-a";
    let subject_b = "operator:subject-b";
    let subject_b_hash = operator_subject_id_hash(subject_b);
    let shared_target = OperatorEventTarget {
        lane_id: "shared-lane".to_owned(),
        generation: Some(7),
    };
    cfg.operator_events
        .append_snapshot_and_resume(
            subject_a,
            &shared_target,
            None,
            None,
            false,
            serde_json::json!({ "source": "subject-a-1" }),
        )
        .expect("append subject-a event");
    cfg.operator_events
        .append_snapshot_and_resume(
            subject_b,
            &shared_target,
            None,
            None,
            false,
            serde_json::json!({ "source": "subject-b-1" }),
        )
        .expect("append subject-b event");
    let subject_a_resume = cfg
        .operator_events
        .append_snapshot_and_resume(
            subject_a,
            &shared_target,
            Some("shared-lane@7/1"),
            Some(1),
            false,
            serde_json::json!({ "source": "subject-a-2" }),
        )
        .expect("resume subject-a stream");
    assert_eq!(subject_a_resume.len(), 1);
    assert_eq!(subject_a_resume[0].id, "shared-lane@7/2");
    assert_eq!(
        subject_a_resume[0].data["subject_id_hash"],
        serde_json::json!(operator_subject_id_hash(subject_a))
    );
    assert_ne!(
        subject_a_resume[0].data["subject_id_hash"],
        serde_json::json!(subject_b_hash),
        "subject-a resume must not replay subject-b events on the same lane id"
    );
}

#[test]
fn operator_events_last_event_id_reports_gap_for_slow_consumer() {
    let (auditor, _sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        operator_events: Arc::new(OperatorEventStore::new()),
        session_lifecycle: Some(Arc::new(StaticLaneLifecycle::with_lanes(&["lane-a"]))),
        ..Default::default()
    };
    let event_request = |target: &'static str, last_event_id: Option<&'static str>| {
        let mut headers = vec![
            ("host".to_owned(), "127.0.0.1".to_owned()),
            ("accept".to_owned(), "text/event-stream".to_owned()),
        ];
        if let Some(last_event_id) = last_event_id {
            headers.push(("last-event-id".to_owned(), last_event_id.to_owned()));
        }
        HttpRequest::new("GET", target, headers, Vec::new()).with_peer_loopback(true)
    };

    for _ in 0..=MAX_OPERATOR_EVENTS_PER_STREAM {
        let response = handle_http_request(
            &test_server(),
            &cfg,
            event_request("/operator/v1/events?lane_id=lane-a&lane_generation=7", None),
        );
        assert_eq!(response.status, 200);
    }

    let gap = handle_http_request(
        &test_server(),
        &cfg,
        event_request(
            "/operator/v1/events?lane_id=lane-a&lane_generation=7",
            Some("lane-a@7/1"),
        ),
    );
    assert_eq!(gap.status, 200);
    let body = String::from_utf8(gap.body.clone()).expect("operator SSE utf-8");
    assert!(body.contains("event: operator.stream_gap"));
    assert!(body.contains("id: lane-a@7/2"));
    assert!(body.contains("\"type\":\"stream_gap\""));
    assert!(body.contains("\"oldest_event_id\":\"lane-a@7/3\""));
    assert!(
        !body.contains("lane-b"),
        "slow-consumer replay must stay within the requested lane"
    );
    let events = sse_json_events(&gap);
    assert_eq!(
        events[0]["event_type"],
        serde_json::json!("operator.stream_gap")
    );
    assert_eq!(events[0]["lane_id"], serde_json::json!("lane-a"));

    let expired_cursor = handle_http_request(
        &test_server(),
        &cfg,
        event_request(
            "/operator/v1/events?lane_id=lane-a&lane_generation=7&cursor=lane-a@7/1",
            None,
        ),
    );
    assert_eq!(expired_cursor.status, 410);
    assert_eq!(
        response_json(&expired_cursor)["data"]["error"],
        serde_json::json!("operator_stream_cursor_expired")
    );
}

fn idempotency_fact(key: &str) -> OperatorIdempotencyFacts {
    OperatorIdempotencyFacts {
        storage_key: key.to_owned(),
        request_id: key.to_owned(),
        idempotency_key_sha256: "k".to_owned(),
        fingerprint_sha256: "f".to_owned(),
        lane_id: None,
        lane_generation: None,
        subject_id_hash: "s".to_owned(),
        grant_sha256: None,
        sql_sha256: None,
        operator_audit_seq: 0,
        started_at: "t".to_owned(),
        completed_at: None,
    }
}

#[test]
fn idempotency_capacity_eviction_spares_in_progress_and_drops_completed() {
    // QA100 .23: capacity eviction must never drop an in-progress entry
    // (response is None) — doing so would discard the marker a retry relies on
    // and let the operator action double-execute. Only completed entries are
    // evictable.
    let mut entries = std::collections::HashMap::new();
    // Oldest entry is in-progress; it must survive.
    entries.insert(
        "in-progress".to_owned(),
        OperatorIdempotencyEntry {
            facts: idempotency_fact("in-progress"),
            response: None,
            created_at: std::time::Instant::now(),
            generation: 1,
        },
    );
    // Fill past the cap with newer, completed entries.
    for i in 0..OPERATOR_IDEMPOTENCY_MAX_ENTRIES {
        let key = format!("done-{i}");
        entries.insert(
            key.clone(),
            OperatorIdempotencyEntry {
                facts: idempotency_fact(&key),
                response: Some(empty_response(200)),
                created_at: std::time::Instant::now(),
                generation: (i + 2) as u64,
            },
        );
    }
    assert!(entries.len() > OPERATOR_IDEMPOTENCY_MAX_ENTRIES);

    evict_completed_operator_idempotency_entries_to_capacity(&mut entries);

    assert!(entries.len() < OPERATOR_IDEMPOTENCY_MAX_ENTRIES);
    assert!(
        entries.contains_key("in-progress"),
        "an in-progress idempotency entry must never be evicted for capacity"
    );
}

#[test]
fn operator_action_idempotency_replays_same_response_and_conflicts_on_drift() {
    let (auditor, _sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(CountingDispatch {
        calls: Arc::clone(&calls),
    }));
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        ..Default::default()
    };
    let first_body = serde_json::json!({
        "idempotency_key": "operator-request-1",
        "tool": "oracle_preview_sql",
        "arguments": { "sql": "UPDATE t SET x = 1 WHERE id = 42" }
    });
    let action_request = |body: &Value| {
        HttpRequest::new(
            "POST",
            "/operator/v1/actions/preview",
            [
                ("host", "127.0.0.1"),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            body.to_string().into_bytes(),
        )
        .with_peer_loopback(true)
    };

    let first = handle_http_request(&server, &cfg, action_request(&first_body));
    assert_eq!(first.status, 200);
    let second = handle_http_request(&server, &cfg, action_request(&first_body));
    assert_eq!(second.status, 200);
    assert_eq!(
        response_json(&second),
        response_json(&first),
        "same idempotency key and request material replays the original response"
    );
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        1,
        "retry must not re-enter guarded dispatch"
    );
    let first_json = response_json(&first);
    assert_eq!(
        first_json["data"]["idempotency"]["request_id"],
        serde_json::json!("operator-request-1")
    );
    assert!(
        first_json["data"]["idempotency"]["grant_sha256"].is_null(),
        "preview has no consumed confirmation grant"
    );
    assert!(
        first_json["data"]["idempotency"]["sql_sha256"]
            .as_str()
            .is_some_and(|hash| hash.starts_with("sha256:"))
    );

    let drifted = serde_json::json!({
        "idempotency_key": "operator-request-1",
        "tool": "oracle_preview_sql",
        "arguments": { "sql": "UPDATE t SET x = 2 WHERE id = 42" }
    });
    let conflict = handle_http_request(&server, &cfg, action_request(&drifted));
    assert_eq!(conflict.status, 409);
    let conflict_json = response_json(&conflict);
    assert_eq!(
        conflict_json["data"]["error"],
        serde_json::json!("operator_idempotency_key_conflict")
    );
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        1,
        "conflicting replay must not re-enter guarded dispatch"
    );
}

#[test]
fn operator_session_set_level_is_lane_bound_preview_apply_drop() {
    let (auditor, _sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(CountingDispatch {
        calls: Arc::clone(&calls),
    }));
    let cfg = HttpTransportConfig {
        stateful: true,
        operator_auditor: Some(auditor),
        session_lifecycle: Some(Arc::new(StaticLaneLifecycle::one_lane())),
        ..Default::default()
    };
    let action_request = |body: &Value| {
        HttpRequest::new(
            "POST",
            "/operator/v1/session/set-level",
            [
                ("host", "127.0.0.1"),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            body.to_string().into_bytes(),
        )
        .with_peer_loopback(true)
    };

    let missing_lane = handle_http_request(
        &server,
        &cfg,
        action_request(&serde_json::json!({
            "idempotency_key": "level-missing-lane",
            "lane_generation": 7,
            "arguments": { "level": "READ_WRITE", "action": "preview" }
        })),
    );
    assert_eq!(missing_lane.status, 400);
    assert_eq!(
        response_json(&missing_lane)["data"]["error"],
        serde_json::json!("operator_lane_required")
    );

    let missing_generation = handle_http_request(
        &server,
        &cfg,
        action_request(&serde_json::json!({
            "idempotency_key": "level-missing-generation",
            "lane_id": "lane-a",
            "arguments": { "level": "READ_WRITE", "action": "preview" }
        })),
    );
    assert_eq!(missing_generation.status, 400);
    assert_eq!(
        response_json(&missing_generation)["data"]["error"],
        serde_json::json!("operator_lane_generation_required")
    );

    let stale_generation = handle_http_request(
        &server,
        &cfg,
        action_request(&serde_json::json!({
            "idempotency_key": "level-stale-generation",
            "lane_id": "lane-a",
            "lane_generation": 6,
            "arguments": { "level": "READ_WRITE", "action": "preview" }
        })),
    );
    assert_eq!(stale_generation.status, 409);
    assert_eq!(
        response_json(&stale_generation)["data"]["error"],
        serde_json::json!("operator_lane_generation_mismatch")
    );
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        0,
        "missing or stale lane generations must fail before guarded dispatch"
    );

    let preview = handle_http_request(
        &server,
        &cfg,
        action_request(&serde_json::json!({
            "idempotency_key": "level-preview",
            "lane_id": "lane-a",
            "lane_generation": 7,
            "arguments": {
                "level": "READ_WRITE",
                "ttl_seconds": 120,
                "action": "preview",
                "execute": false
            }
        })),
    );
    assert_eq!(preview.status, 200);
    let preview_json = response_json(&preview);
    let preview_result = &preview_json["data"]["mcp_response"]["result"]["structuredContent"];
    assert_eq!(
        preview_json["data"]["mcp_tool"],
        serde_json::json!("oracle_set_session_level")
    );
    assert_eq!(
        preview_json["data"]["idempotency"]["lane_id"],
        serde_json::json!("lane-a")
    );
    assert_eq!(
        preview_json["data"]["idempotency"]["lane_generation"],
        serde_json::json!(7)
    );
    assert_eq!(
        preview_result["tool"],
        serde_json::json!("oracle_set_session_level")
    );
    assert_eq!(
        preview_result["args"]["level"],
        serde_json::json!("READ_WRITE")
    );
    assert_eq!(
        preview_result["args"]["ttl_seconds"],
        serde_json::json!(120)
    );
    assert_eq!(preview_result["args"]["execute"], serde_json::json!(false));

    let apply = handle_http_request(
        &server,
        &cfg,
        action_request(&serde_json::json!({
            "idempotency_key": "level-apply",
            "lane_id": "lane-a",
            "lane_generation": 7,
            "arguments": {
                "level": "READ_WRITE",
                "ttl_seconds": 120,
                "action": "apply",
                "execute": true,
                "confirm": "opaque-session-level-grant"
            }
        })),
    );
    assert_eq!(apply.status, 200);
    let apply_json = response_json(&apply);
    let apply_result = &apply_json["data"]["mcp_response"]["result"]["structuredContent"];
    assert_eq!(apply_result["args"]["execute"], serde_json::json!(true));
    assert_eq!(
        apply_result["args"]["confirm"],
        serde_json::json!("opaque-session-level-grant")
    );

    let drop = handle_http_request(
        &server,
        &cfg,
        action_request(&serde_json::json!({
            "idempotency_key": "level-drop",
            "lane_id": "lane-a",
            "lane_generation": 7,
            "arguments": { "action": "drop" }
        })),
    );
    assert_eq!(drop.status, 200);
    let drop_json = response_json(&drop);
    let drop_result = &drop_json["data"]["mcp_response"]["result"]["structuredContent"];
    assert_eq!(drop_result["args"]["action"], serde_json::json!("drop"));
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        3,
        "missing-lane request must fail before dispatch; preview/apply/drop must dispatch"
    );
}

#[test]
fn operator_idempotency_ledger_reports_in_progress_before_completion() {
    let ledger = OperatorIdempotencyLedger::new();
    let subject = AuditSubject::new("local-owner", "fixture");
    let request = HttpRequest::new(
        "POST",
        "/operator/v1/actions/execute",
        [
            ("host", "127.0.0.1"),
            ("content-type", "application/json"),
            ("accept", "application/json"),
            ("idempotency-key", "execute-once"),
        ],
        Vec::new(),
    )
    .with_peer_loopback(true);
    let payload = serde_json::json!({
        "tool": "oracle_execute",
        "arguments": {
            "sql": "UPDATE t SET x = 1 WHERE id = 7",
            "confirm": "grant-ref"
        }
    });
    let payload = payload.as_object().expect("payload object");
    let arguments = payload.get("arguments").cloned().expect("arguments");
    let facts = operator_idempotency_facts(OperatorIdempotencyInput {
        request: &request,
        payload,
        operator_subject: &subject,
        route: OperatorRouteKind::ActionExecute,
        tool: "oracle_execute",
        arguments: &arguments,
        binding: None,
        operator_audit_seq: 9,
    });

    let lease = match ledger.begin(&request.path, facts.clone()) {
        OperatorIdempotencyBegin::Fresh(lease) => lease,
        _ => panic!("first reservation must be fresh"),
    };
    let in_progress = match ledger.begin(&request.path, facts.clone()) {
        OperatorIdempotencyBegin::InProgress(response) => response,
        _ => panic!("duplicate before completion must be typed in-progress"),
    };
    assert_eq!(in_progress.status, 409);
    let in_progress_json = response_json(&in_progress);
    assert_eq!(
        in_progress_json["data"]["error"],
        serde_json::json!("operator_idempotency_in_progress")
    );
    assert!(
        in_progress_json["data"]["idempotency"]["grant_sha256"]
            .as_str()
            .is_some_and(|hash| hash.starts_with("sha256:"))
    );

    let completed = facts.completed("unix:42".to_owned());
    let original = operator_json_response(
        200,
        &request.path,
        json!({ "status": "forwarded", "idempotency": completed.as_json("forwarded") }),
    );
    ledger.complete(lease, completed, original.clone());
    let replay = match ledger.begin(&request.path, facts) {
        OperatorIdempotencyBegin::Replay(response) => response,
        _ => panic!("duplicate after completion must replay"),
    };
    assert_eq!(replay, original);
}

#[test]
fn operator_idempotency_fresh_lease_drop_releases_panic_stranded_marker() {
    let ledger = OperatorIdempotencyLedger::new();
    let facts = idempotency_fact("panic-safe");

    let panic_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _lease = match ledger.begin("/operator/v1/actions/execute", facts.clone()) {
            OperatorIdempotencyBegin::Fresh(lease) => lease,
            _ => panic!("first reservation must be fresh"),
        };
        panic!("synthetic operator unwind before completion");
    }));
    assert!(panic_result.is_err());

    match ledger.begin("/operator/v1/actions/execute", facts) {
        OperatorIdempotencyBegin::Fresh(_lease) => {}
        other => panic!(
            "panic-dropped lease must immediately permit a fresh retry, got {}",
            operator_idempotency_begin_kind(&other)
        ),
    }
}

#[test]
fn operator_idempotency_stale_lease_drop_cannot_remove_newer_generation() {
    let ledger = OperatorIdempotencyLedger::new();
    let facts = idempotency_fact("same-key");
    let stale_lease = match ledger.begin("/operator/v1/actions/execute", facts.clone()) {
        OperatorIdempotencyBegin::Fresh(lease) => lease,
        _ => panic!("first reservation must be fresh"),
    };
    let newer_generation = stale_lease.generation_for_test().saturating_add(1);
    ledger.insert_for_test(
        facts.storage_key.clone(),
        OperatorIdempotencyEntry {
            facts: facts.clone(),
            response: None,
            created_at: std::time::Instant::now(),
            generation: newer_generation,
        },
    );

    drop(stale_lease);

    match ledger.begin("/operator/v1/actions/execute", facts) {
        OperatorIdempotencyBegin::InProgress(response) => {
            assert_eq!(response.status, 409);
            assert_eq!(
                response_json(&response)["data"]["error"],
                serde_json::json!("operator_idempotency_in_progress")
            );
        }
        other => panic!(
            "stale lease drop must leave the newer in-progress generation intact, got {}",
            operator_idempotency_begin_kind(&other)
        ),
    }
}

fn operator_idempotency_begin_kind(begin: &OperatorIdempotencyBegin) -> &'static str {
    match begin {
        OperatorIdempotencyBegin::Fresh(_) => "fresh",
        OperatorIdempotencyBegin::Replay(_) => "replay",
        OperatorIdempotencyBegin::InProgress(_) => "in_progress",
        OperatorIdempotencyBegin::Conflict(_) => "conflict",
        OperatorIdempotencyBegin::CapacityExhausted(_) => "capacity_exhausted",
    }
}

#[test]
fn workbench_no_bypass_guard_is_the_feature() {
    let (auditor, _sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(WorkbenchDispatch {
        calls: Arc::clone(&calls),
    }));
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        ..Default::default()
    };
    let action_request = |path: &'static str, body: &Value| {
        HttpRequest::new(
            "POST",
            path,
            [
                ("host", "127.0.0.1"),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            body.to_string().into_bytes(),
        )
        .with_peer_loopback(true)
    };

    let write_sql = "UPDATE accounts SET status = 'HOLD' WHERE id = :1";
    let direct_decision = Classifier::default().classify(write_sql);
    let preview = handle_http_request(
        &server,
        &cfg,
        action_request(
            "/operator/v1/actions/preview",
            &serde_json::json!({
                "idempotency_key": "workbench-preview",
                "tool": "oracle_preview_sql",
                "arguments": { "sql": write_sql }
            }),
        ),
    );
    assert_eq!(preview.status, 200);
    let preview_result =
        response_json(&preview)["data"]["mcp_response"]["result"]["structuredContent"].clone();
    assert_eq!(
        preview_result["tool"],
        serde_json::json!("oracle_preview_sql")
    );
    assert_eq!(preview_result["args"]["sql"], serde_json::json!(write_sql));
    assert_eq!(
        preview_result["classification"]["required_level"],
        serde_json::to_value(direct_decision.required_level).expect("level serializes"),
        "workbench classify must be the same MCP classifier decision agents get"
    );

    let read_sql = "SELECT * FROM dual";
    let read = handle_http_request(
        &server,
        &cfg,
        action_request(
            "/operator/v1/actions/execute",
            &serde_json::json!({
                "idempotency_key": "workbench-read",
                "tool": "oracle_query",
                "arguments": { "sql": read_sql, "max_rows": 100 }
            }),
        ),
    );
    assert_eq!(read.status, 200);
    let read_result =
        response_json(&read)["data"]["mcp_response"]["result"]["structuredContent"].clone();
    assert_eq!(read_result["tool"], serde_json::json!("oracle_query"));
    assert_eq!(read_result["args"]["sql"], serde_json::json!(read_sql));

    let execute = handle_http_request(
        &server,
        &cfg,
        action_request(
            "/operator/v1/actions/execute",
            &serde_json::json!({
                "idempotency_key": "workbench-commit",
                "tool": "oracle_execute",
                "arguments": {
                    "sql": write_sql,
                    "binds": [42],
                    "commit": true,
                    "confirm": "opaque-preview-grant"
                }
            }),
        ),
    );
    assert_eq!(execute.status, 200);
    let execute_result =
        response_json(&execute)["data"]["mcp_response"]["result"]["structuredContent"].clone();
    assert_eq!(execute_result["tool"], serde_json::json!("oracle_execute"));
    assert_eq!(execute_result["args"]["sql"], serde_json::json!(write_sql));
    assert_eq!(execute_result["args"]["commit"], serde_json::json!(true));
    assert_eq!(
        execute_result["args"]["confirm"],
        serde_json::json!("opaque-preview-grant")
    );

    let preview_bypass = handle_http_request(
        &server,
        &cfg,
        action_request(
            "/operator/v1/actions/preview",
            &serde_json::json!({
                "tool": "oracle_execute",
                "arguments": { "sql": write_sql, "commit": true, "confirm": "grant" }
            }),
        ),
    );
    assert_eq!(preview_bypass.status, 400);
    assert_eq!(
        response_json(&preview_bypass)["data"]["error"],
        serde_json::json!("operator_action_tool_not_allowed")
    );

    let compatibility_bypass = handle_http_request(
        &server,
        &cfg,
        action_request(
            "/operator/v1/actions/execute",
            &serde_json::json!({
                "tool": "execute_approved",
                "arguments": { "sql": write_sql, "token": "legacy-token" }
            }),
        ),
    );
    assert_eq!(compatibility_bypass.status, 400);
    assert_eq!(
        response_json(&compatibility_bypass)["data"]["error"],
        serde_json::json!("operator_action_tool_not_allowed")
    );
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        3,
        "blocked workbench bypass attempts must not enter dispatch"
    );
}

#[test]
fn operator_http_200_preserves_mcp_failure_and_partial_apply_contract() {
    let (auditor, sink) = operator_auditor();
    let dir = dashboard_test_dir("operator-semantic-outcome");
    let proposals = Arc::new(
        crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
            .expect("proposal store"),
    );
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        change_proposals: Some(proposals),
        ..Default::default()
    };
    let server = busy_server();

    let forwarded = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/actions/execute",
            &serde_json::json!({
                "idempotency_key": "semantic-outcome-workbench",
                "tool": "oracle_query",
                "arguments": { "sql": "SELECT 1 FROM dual", "max_rows": 1 }
            }),
        ),
    );
    assert_eq!(
        forwarded.status, 200,
        "JSON-RPC/MCP semantic failures intentionally keep a successful HTTP envelope"
    );
    let forwarded_json = response_json(&forwarded);
    assert_eq!(
        forwarded_json["data"]["status"],
        serde_json::json!("forwarded")
    );
    assert_eq!(
        forwarded_json["data"]["mcp_response"]["result"]["isError"],
        serde_json::json!(true)
    );
    assert_eq!(
        forwarded_json["data"]["mcp_response"]["result"]["structuredContent"]["error_class"],
        serde_json::json!("BUSY")
    );

    let draft = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/change-proposals/draft",
            &serde_json::json!({
                "profile": "prod",
                "author": "human",
                "title": "Semantic outcome fixture",
                "statements": [{
                    "sql_template": "SELECT 1 FROM dual",
                    "unit": "read"
                }]
            }),
        ),
    );
    assert_eq!(draft.status, 200);
    let proposal_id = response_json(&draft)["data"]["proposal"]["id"]
        .as_str()
        .expect("proposal id")
        .to_owned();
    let apply = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/change-proposals/apply",
            &serde_json::json!({
                "proposal_id": proposal_id,
                "idempotency_key": "semantic-outcome-proposal"
            }),
        ),
    );
    assert_eq!(
        apply.status, 200,
        "the proposal route reports a terminal domain outcome inside operator.v1"
    );
    let apply_json = response_json(&apply);
    assert_eq!(
        apply_json["data"]["status"],
        serde_json::json!("stopped_on_failure")
    );
    assert_eq!(
        apply_json["data"]["results"][0]["action_response"]["data"]["mcp_response"]["result"]["isError"],
        serde_json::json!(true),
        "the client decoder must inspect the nested failed statement, not HTTP 200"
    );

    let records = sink.records();
    assert_eq!(records.len(), 6);
    assert_operator_audit_pair(&records[0..2], AuditDecision::Allowed, AuditOutcome::Failed);
    assert_operator_audit_pair(
        &records[2..4],
        AuditDecision::Allowed,
        AuditOutcome::Succeeded,
    );
    assert_operator_audit_pair(&records[4..6], AuditDecision::Allowed, AuditOutcome::Failed);
}

#[test]
fn operator_http_200_mcp_policy_refusal_is_a_blocked_terminal() {
    let (auditor, sink) = operator_auditor();
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        ..Default::default()
    };
    let server = server_with_dispatch(Arc::new(PolicyDeniedDispatch));
    let response = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/actions/execute",
            &serde_json::json!({
                "idempotency_key": "semantic-policy-refusal",
                "tool": "oracle_query",
                "arguments": { "sql": "SELECT 1 FROM dual" }
            }),
        ),
    );

    assert_eq!(response.status, 200);
    assert_eq!(
        response_json(&response)["data"]["mcp_response"]["result"]["structuredContent"]["error_class"],
        serde_json::json!("POLICY_DENIED")
    );
    assert_operator_audit_pair(
        &sink.records(),
        AuditDecision::Blocked,
        AuditOutcome::Failed,
    );
}

#[test]
fn operator_execute_allows_read_only_metadata_tools_for_explorer() {
    let (auditor, _sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(WorkbenchDispatch {
        calls: Arc::clone(&calls),
    }));
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        ..Default::default()
    };
    let action_request = |path: &'static str, body: &Value| {
        HttpRequest::new(
            "POST",
            path,
            [
                ("host", "127.0.0.1"),
                ("content-type", "application/json"),
                ("accept", "application/json"),
            ],
            body.to_string().into_bytes(),
        )
        .with_peer_loopback(true)
    };
    let metadata_tools = [
        ("oracle_connection_info", serde_json::json!({})),
        (
            "oracle_list_schemas",
            serde_json::json!({ "name_like": "APP%", "max_rows": 10 }),
        ),
        (
            "oracle_search_objects",
            serde_json::json!({
                "owner": "APP",
                "object_type": "TABLE",
                "name_like": "CUSTOMER%",
                "detail_level": "names",
                "max_rows": 10
            }),
        ),
        (
            "oracle_get_ddl",
            serde_json::json!({ "owner": "APP", "name": "CUSTOMERS", "object_type": "TABLE" }),
        ),
        (
            "oracle_get_source",
            serde_json::json!({
                "owner": "APP",
                "name": "PKG_CUSTOMERS",
                "object_type": "PACKAGE",
                "max_chars": 4000
            }),
        ),
        (
            "oracle_plsql_parse",
            serde_json::json!({ "source": "CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END;" }),
        ),
        (
            "oracle_plsql_analyze",
            serde_json::json!({ "project_root": "." }),
        ),
        (
            "oracle_plsql_lineage",
            serde_json::json!({
                "project_root": ".",
                "target": "APP.PKG_CUSTOMERS",
                "direction": "bidirectional",
                "max_depth": 2
            }),
        ),
        (
            "oracle_plsql_sast",
            serde_json::json!({ "project_root": ".", "format": "json" }),
        ),
        (
            "oracle_plsql_doc",
            serde_json::json!({
                "source": "/** customer package */\nCREATE PACKAGE pkg_customers AS END;",
                "query": "customer"
            }),
        ),
        (
            "oracle_plsql_what_breaks",
            serde_json::json!({
                "changeset": { "objects": [], "unclassified_files": [] },
                "mode": "source_only"
            }),
        ),
    ];
    let expected_count = metadata_tools.len();

    for (tool, arguments) in metadata_tools {
        let response = handle_http_request(
            &server,
            &cfg,
            action_request(
                "/operator/v1/actions/execute",
                &serde_json::json!({
                    "idempotency_key": format!("explorer:{tool}"),
                    "tool": tool,
                    "arguments": arguments
                }),
            ),
        );
        assert_eq!(response.status, 200, "{tool} should be forwarded");
        let result =
            response_json(&response)["data"]["mcp_response"]["result"]["structuredContent"].clone();
        assert_eq!(result["tool"], serde_json::json!(tool));
    }

    let preview_response = handle_http_request(
        &server,
        &cfg,
        action_request(
            "/operator/v1/actions/preview",
            &serde_json::json!({
                "tool": "oracle_search_objects",
                "arguments": { "owner": "APP", "detail_level": "names" }
            }),
        ),
    );
    assert_eq!(preview_response.status, 400);
    assert_eq!(
        response_json(&preview_response)["data"]["error"],
        serde_json::json!("operator_action_tool_not_allowed")
    );
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        expected_count,
        "rejected preview metadata action must not enter dispatch"
    );
}

#[test]
fn dashboard_operator_auth_enforces_origin_even_for_authenticated_principals() {
    // QA100 .87: an authenticated principal (e.g. an ambient mTLS client cert the
    // browser attaches automatically) must NOT bypass the browser origin /
    // Sec-Fetch CSRF check — otherwise a hostile page could drive the dashboard
    // with the victim's ambient credential.
    let dir = dashboard_test_dir("origin-csrf-87");
    let auth = Arc::new(
        DashboardAuth::new(dir.clone(), "http://127.0.0.1").expect("dashboard auth builds"),
    );
    let cfg = HttpTransportConfig {
        dashboard_auth: Some(Arc::clone(&auth)),
        ..Default::default()
    };
    let request = |origin: Option<&'static str>, sec_fetch: Option<&'static str>| {
        let mut headers = vec![
            ("host".to_owned(), "127.0.0.1".to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
        ];
        if let Some(origin) = origin {
            headers.push(("origin".to_owned(), origin.to_owned()));
        }
        if let Some(sec_fetch) = sec_fetch {
            headers.push(("sec-fetch-site".to_owned(), sec_fetch.to_owned()));
        }
        HttpRequest::new("POST", "/dashboard/api/action", headers, Vec::new())
    };

    // Authenticated + cross-origin => refused (the fix).
    let refused = enforce_dashboard_operator_auth(
        &cfg,
        &request(Some("http://evil.example"), Some("cross-site")),
        true,
    )
    .expect("a cross-origin authenticated request must be refused");
    assert_eq!(refused.status, 403);

    // Authenticated + same-origin => allowed.
    assert!(
        enforce_dashboard_operator_auth(
            &cfg,
            &request(Some("http://127.0.0.1"), Some("same-origin")),
            true,
        )
        .is_none(),
        "a same-origin authenticated request passes"
    );

    // Authenticated non-browser (no Origin / Sec-Fetch headers) => allowed, so
    // bearer/mTLS API clients are unaffected.
    assert!(
        enforce_dashboard_operator_auth(&cfg, &request(None, None), true).is_none(),
        "a non-browser authenticated request (no browser headers) passes"
    );
}

#[test]
fn dashboard_structured_ddl_preview_remains_available() {
    let (auditor, sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(WorkbenchDispatch {
        calls: Arc::clone(&calls),
    }));
    let dir = dashboard_test_dir("ddl-preview");
    let auth = Arc::new(
        DashboardAuth::new(dir.clone(), "http://127.0.0.1").expect("dashboard auth builds"),
    );
    let cfg = HttpTransportConfig {
        dashboard_auth: Some(Arc::clone(&auth)),
        operator_auditor: Some(auditor),
        ..Default::default()
    };
    let ticket = crate::dashboard_auth::mint_dashboard_pairing_ticket_for_test(auth.as_ref())
        .expect("ticket mints");
    let login = auth
        .exchange_ticket(&ticket.code, auth.audience(), false)
        .expect("login works");
    let cookie_pair = login.session_cookie.split(';').next().expect("cookie pair");
    let view = auth
        .session_view(Some(cookie_pair))
        .expect("session view works");
    let preview_ticket = view
        .action_tickets
        .iter()
        .find(|ticket| ticket.path == "/operator/v1/actions/preview")
        .expect("preview action ticket");
    let response = handle_http_request(
        &server,
        &cfg,
        HttpRequest::new(
            "POST",
            "/operator/v1/actions/preview",
            [
                ("host", "127.0.0.1"),
                ("origin", "http://127.0.0.1"),
                ("sec-fetch-site", "same-origin"),
                ("content-type", "application/json"),
                ("accept", "application/json"),
                ("cookie", cookie_pair),
                (DASHBOARD_CSRF_HEADER, view.csrf_token.as_str()),
                (
                    DASHBOARD_ACTION_TICKET_HEADER,
                    preview_ticket.ticket.as_str(),
                ),
            ],
            serde_json::json!({
                "idempotency_key": "ddl-preview-compile",
                "tool": "oracle_compile_object",
                "arguments": {
                    "owner": "APP",
                    "object_type": "PACKAGE",
                    "name": "P",
                    "execute": true
                }
            })
            .to_string()
            .into_bytes(),
        )
        .with_peer_loopback(true),
    );
    assert_eq!(response.status, 200);
    assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);
    assert_eq!(
        response_json(&response)["data"]["mcp_response"]["result"]["structuredContent"]["args"]["execute"],
        serde_json::json!(false),
        "preview route must force the structured tool into non-executing mode"
    );
    assert_operator_audit_pair(
        &sink.records(),
        AuditDecision::Allowed,
        AuditOutcome::Succeeded,
    );
}

#[test]
fn non_browser_operator_keeps_structured_ddl_dispatch_path() {
    let (auditor, sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(WorkbenchDispatch {
        calls: Arc::clone(&calls),
    }));
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        ..Default::default()
    };
    let response = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/actions/execute",
            &serde_json::json!({
                "idempotency_key": "non-browser-create-or-replace",
                "tool": "oracle_create_or_replace",
                "arguments": {
                    "source_code": "CREATE OR REPLACE VIEW v AS SELECT 1 x FROM dual",
                    "execute": true,
                    "confirm": "opaque-preview-grant"
                }
            }),
        ),
    );

    assert_eq!(response.status, 200);
    assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);
    assert_operator_audit_pair(
        &sink.records(),
        AuditDecision::Allowed,
        AuditOutcome::Succeeded,
    );
}

#[test]
fn streaming_dispatch_requires_a_valid_jsonrpc_request() {
    // QA100 .61: the streaming path is selected only from a well-formed JSON-RPC
    // 2.0 tools/call request. An invalid envelope must fall through to the main
    // dispatcher (which returns a proper JSON-RPC error) rather than being
    // streamed unvalidated.
    assert!(
        streaming_oracle_query_call(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "oracle_query", "arguments": { "sql": "SELECT 1 FROM dual", "streaming": true } },
        }))
        .is_some(),
        "a well-formed JSON-RPC 2.0 streaming request selects streaming"
    );

    let rejected = [
        // missing jsonrpc
        serde_json::json!({ "id": 1, "method": "tools/call", "params": { "name": "oracle_query", "arguments": { "streaming": true } } }),
        // wrong jsonrpc version
        serde_json::json!({ "jsonrpc": "1.0", "id": 1, "method": "tools/call", "params": { "name": "oracle_query", "arguments": { "streaming": true } } }),
        // structured id (not a valid request id)
        serde_json::json!({ "jsonrpc": "2.0", "id": { "x": 1 }, "method": "tools/call", "params": { "name": "oracle_query", "arguments": { "streaming": true } } }),
        // null id
        serde_json::json!({ "jsonrpc": "2.0", "id": null, "method": "tools/call", "params": { "name": "oracle_query", "arguments": { "streaming": true } } }),
        // notification (no id)
        serde_json::json!({ "jsonrpc": "2.0", "method": "tools/call", "params": { "name": "oracle_query", "arguments": { "streaming": true } } }),
        // streaming not requested (existing behavior preserved)
        serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "oracle_query", "arguments": { "streaming": false } } }),
    ];
    for req in &rejected {
        assert!(
            streaming_oracle_query_call(req).is_none(),
            "invalid/non-streaming request must not select streaming: {req}"
        );
    }
}

#[test]
fn restored_dashboard_read_only_actions_are_allowed_on_execute() {
    // QA100 .22: the dashboard's capabilities view and global source search were
    // dropped from the operator allowlist, so those read-only actions failed
    // closed. Both are now explicitly allowed on the execute route (and only
    // there), while default-deny still holds for tools never exposed.
    for tool in ["oracle_capabilities", "oracle_search_source"] {
        let policy = operator_action_tool_policy(tool)
            .unwrap_or_else(|| panic!("{tool} must be an allowed operator action"));
        assert_eq!(policy.browser_apply, BrowserApplyPolicy::Allow, "{tool}");
        assert!(
            policy.allows(OperatorRouteKind::ActionExecute),
            "{tool} must be allowed on the execute route"
        );
        assert!(
            !policy.allows(OperatorRouteKind::ActionConfirm),
            "{tool} is read-only and must not be a mutating confirm action"
        );
    }
    assert!(
        operator_action_tool_policy("oracle_totally_unlisted_tool").is_none(),
        "default-deny still holds for tools not deliberately exposed"
    );
}

#[test]
fn every_browser_action_tool_has_an_explicit_release_policy() {
    let mut names = std::collections::BTreeSet::new();
    for policy in OPERATOR_ACTION_TOOL_POLICIES {
        assert!(
            names.insert(policy.tool),
            "duplicate policy for {}",
            policy.tool
        );
        assert_ne!(policy.routes, 0, "{} has no allowed route", policy.tool);
        assert_ne!(policy.browser_apply, BrowserApplyPolicy::OperatorOnlyEditionFlip,
            "generic browser tool {} cannot inherit edition-route authority", policy.tool);
    }
    for tool in [
        "oracle_compile_object",
        "oracle_create_or_replace",
        "oracle_patch_source",
    ] {
        assert_eq!(
            operator_action_tool_policy(tool).map(|policy| policy.browser_apply),
            Some(BrowserApplyPolicy::DdlMutation),
            "structured mutation tool must be explicitly release-gated: {tool}"
        );
    }
    assert_eq!(
        operator_action_tool_policy("oracle_execute").map(|policy| policy.browser_apply),
        Some(BrowserApplyPolicy::ClassifySql)
    );
    let admin = dashboard_workbench_release_gate(
        true,
        OperatorRouteKind::ActionConfirm,
        "oracle_execute",
        &serde_json::json!({"sql": "GRANT SELECT ON app.orders TO reporting"}),
    )
    .expect("browser Admin SQL must be release-gated");
    assert_eq!(
        admin["required_level"],
        serde_json::json!(oraclemcp_guard::OperatingLevel::Admin)
    );
    assert!(
        dashboard_workbench_release_gate(
            true,
            OperatorRouteKind::ActionExecute,
            "oracle_execute",
            &serde_json::json!({"sql": "UPDATE t SET x = 1 WHERE id = 2"}),
        )
        .is_none(),
        "ordinary DML behavior must not be changed by the DDL release gate"
    );
    assert!(
        dashboard_workbench_release_gate(
            true,
            OperatorRouteKind::ActionExecute,
            "oracle_query",
            &serde_json::json!({"sql": "SELECT 1 FROM dual"}),
        )
        .is_none(),
        "read tools remain browser-allowed"
    );
    let unresolved = dashboard_workbench_release_gate(
        true,
        OperatorRouteKind::ActionExecute,
        "oracle_execute",
        &serde_json::json!({}),
    )
    .expect("unclassifiable browser SQL must fail closed");
    assert_eq!(
        unresolved["error"],
        serde_json::json!("dashboard_action_policy_unresolved")
    );
}

#[test]
fn cp_apply_reclassifies_never_trusts_stored_verdict() {
    let (auditor, _sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(WorkbenchDispatch {
        calls: Arc::clone(&calls),
    }));
    let dir = dashboard_test_dir("cp-reclassify");
    let store = Arc::new(
        crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
            .expect("proposal store"),
    );
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        change_proposals: Some(store),
        ..Default::default()
    };
    let write_sql = "UPDATE accounts SET status = :1 WHERE id = :2";
    let read_sql = "SELECT status FROM accounts WHERE id = :1";
    let draft = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/change-proposals/draft",
            &serde_json::json!({
                "profile": "prod",
                "author": "agent",
                "title": "Hold account",
                "stored_verdict": { "marker": "never-serialize-stored-verdict" },
                "statements": [{
                    "sql_template": write_sql,
                    "binds": ["HOLD", 42],
                    "stored_verdict": { "marker": "never-serialize-stored-verdict" }
                }, {
                    "sql_template": read_sql,
                    "binds": [42],
                    "unit": "read",
                    "stored_verdict": { "marker": "never-serialize-stored-verdict" }
                }]
            }),
        ),
    );
    assert_eq!(draft.status, 200);
    let draft_json = response_json(&draft);
    let proposal_id = draft_json["data"]["proposal"]["id"]
        .as_str()
        .expect("proposal id");
    assert_eq!(
        draft_json["data"]["proposal"]["statements"][0]["draft_verdict"]["required_level"],
        serde_json::json!("READ_WRITE")
    );
    assert!(
        !draft_json
            .to_string()
            .contains("never-serialize-stored-verdict"),
        "proposal views must not serialize stored verdict payloads"
    );
    assert!(
        !draft_json.to_string().contains("HOLD"),
        "proposal views must not serialize captured bind values"
    );

    let apply = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/change-proposals/apply",
            &serde_json::json!({
                "proposal_id": proposal_id,
                "confirm": "opaque-preview-grant",
                "commit": true,
                "idempotency_key": "cp-apply"
            }),
        ),
    );
    assert_eq!(apply.status, 200);
    let apply_json = response_json(&apply);
    let write_result = &apply_json["data"]["results"][0];
    let read_result = &apply_json["data"]["results"][1];
    assert_eq!(apply_json["data"]["status"], serde_json::json!("applied"));
    assert_eq!(
        write_result["reclassified"]["required_level"],
        serde_json::json!("READ_WRITE"),
        "apply must classify the current SQL template, not trust stored verdicts"
    );
    assert_eq!(
        read_result["reclassified"]["required_level"],
        serde_json::json!("READ_ONLY"),
        "read proposal apply must also classify the current SQL template"
    );
    assert_eq!(
        write_result["stored_verdict_ignored"],
        serde_json::json!(true)
    );
    let dispatched_write =
        &write_result["action_response"]["data"]["mcp_response"]["result"]["structuredContent"];
    let dispatched_read =
        &read_result["action_response"]["data"]["mcp_response"]["result"]["structuredContent"];
    assert_eq!(
        dispatched_write["tool"],
        serde_json::json!("oracle_execute")
    );
    assert_eq!(
        dispatched_write["classification"]["required_level"],
        serde_json::json!("READ_WRITE")
    );
    assert_eq!(
        dispatched_write["args"]["sql"],
        serde_json::json!(write_sql)
    );
    assert_eq!(
        dispatched_write["args"]["binds"],
        serde_json::json!(["HOLD", 42])
    );
    assert_eq!(dispatched_read["tool"], serde_json::json!("oracle_query"));
    assert_eq!(dispatched_read["args"]["sql"], serde_json::json!(read_sql));
    assert_eq!(dispatched_read["args"]["binds"], serde_json::json!([42]));
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        2,
        "proposal apply should enter dispatch once per statement after reclassification"
    );
}

#[test]
fn change_proposal_apply_preserves_the_exact_lane_generation() {
    let (auditor, _sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(WorkbenchDispatch {
        calls: Arc::clone(&calls),
    }));
    let dir = dashboard_test_dir("cp-lane-generation");
    let store = Arc::new(
        crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
            .expect("proposal store"),
    );
    let cfg = HttpTransportConfig {
        stateful: true,
        operator_auditor: Some(auditor),
        change_proposals: Some(store),
        session_lifecycle: Some(Arc::new(StaticLaneLifecycle::one_lane())),
        ..Default::default()
    };
    let draft = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/change-proposals/draft",
            &serde_json::json!({
                "profile": "prod",
                "author": "human",
                "statements": [{
                    "sql_template": "SELECT 1 FROM dual",
                    "unit": "read"
                }]
            }),
        ),
    );
    assert_eq!(draft.status, 200);
    let proposal_id = response_json(&draft)["data"]["proposal"]["id"]
        .as_str()
        .expect("proposal id")
        .to_owned();
    let apply = |generation: Option<u64>, key: &str| {
        let mut body = serde_json::json!({
            "proposal_id": proposal_id,
            "lane_id": "lane-a",
            "idempotency_key": key,
        });
        if let Some(generation) = generation {
            body["lane_generation"] = serde_json::json!(generation);
        }
        handle_http_request(
            &server,
            &cfg,
            operator_json_post("/operator/v1/change-proposals/apply", &body),
        )
    };

    let missing = response_json(&apply(None, "cp-generation-missing"));
    assert_eq!(
        missing["data"]["status"],
        serde_json::json!("stopped_on_failure")
    );
    assert_eq!(
        missing["data"]["results"][0]["action_response"]["data"]["error"],
        serde_json::json!("operator_lane_generation_required")
    );
    let stale = response_json(&apply(Some(6), "cp-generation-stale"));
    assert_eq!(
        stale["data"]["results"][0]["action_response"]["data"]["error"],
        serde_json::json!("operator_lane_generation_mismatch")
    );
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        0,
        "missing and stale generations must not enter dispatch"
    );

    let exact = response_json(&apply(Some(7), "cp-generation-exact"));
    assert_eq!(exact["data"]["status"], serde_json::json!("applied"));
    assert_eq!(exact["data"]["lane_id"], serde_json::json!("lane-a"));
    assert_eq!(exact["data"]["lane_generation"], serde_json::json!(7));
    assert_eq!(
        exact["data"]["results"][0]["action_response"]["data"]["idempotency"]["lane_generation"],
        serde_json::json!(7),
        "the forwarded action must retain the caller's exact lane generation"
    );
    assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);
}

#[test]
fn local_only_principal_can_read_but_cannot_open_an_effect_capable_request() {
    struct LocalOnlyReader(Arc<AtomicUsize>);
    impl ToolDispatch for LocalOnlyReader {
        fn dispatch<'a>(&'a self, _: &'a Cx, _: DispatchContext<'a>, name: &'a str, args: Value) -> DispatchFuture<'a> {
            assert_eq!(name, "oracle_query");
            assert_eq!(args["sql"], "SELECT 1 AS N FROM DUAL");
            self.0.fetch_add(1, AtomicOrdering::SeqCst);
            Box::pin(async { Outcome::Ok(serde_json::json!({"rows":[{"N":"1"}], "row_count":1})) })
        }
    }
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(LocalOnlyReader(Arc::clone(&calls))));
    let scope = server.service_state_pdb_identity_blocking_with_context(DispatchContext::default());
    assert!(matches!(scope, oraclemcp_db::PdbIdentityScope::LocalOnly { .. }));
    let dir = dashboard_test_dir("local-only-open-refused-read-allowed");
    let store = crate::change_proposal::ChangeProposalStore::open(dir.join("state")).unwrap();
    let profile: oraclemcp_config::ConnectionProfile = serde_json::from_value(serde_json::json!({
        "name":"stage", "connect_string":"synthetic:1521/service", "max_level":"DDL", "edition_change_requests":true,
    })).unwrap();
    let error = store.open_change_request(crate::change_proposal::EditionProposalCreateRequest {
        profile:"stage".into(), child_edition:"CHILD_A".into(), base_edition:"ORA$BASE".into(),
        objects:Vec::new(), coordination_scope:scope,
    }, &profile, None, "unproven-open").unwrap_err();
    assert!(matches!(error, crate::change_proposal::ChangeProposalError::DatabaseIdentityRequired));
    assert!(error.to_string().contains("SYS.V_$CONTAINERS"));
    assert!(store.list_edition_proposals().unwrap().is_empty());
    let read = server.run_tool_blocking("oracle_query".into(), serde_json::json!({"sql":"SELECT 1 AS N FROM DUAL"}));
    assert_ne!(read["isError"], true);
    assert_eq!(read["structuredContent"]["row_count"], 1);
    assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);
}

#[test]
fn verified_review_submission_is_cas_idempotent_and_each_http_attempt_is_audited() {
    let (auditor, sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(WorkbenchDispatch { calls: Arc::clone(&calls) }));
    let dir = dashboard_test_dir("verified-review-cas");
    let store = Arc::new(crate::change_proposal::ChangeProposalStore::open(dir.join("state")).unwrap());
    let verified = crate::change_proposal::test_verified_edition_request(&store, "stage", "CHILD_A", "ORA$BASE");
    let cfg = HttpTransportConfig { operator_auditor:Some(auditor), change_proposals:Some(store), ..Default::default() };
    let body = serde_json::json!({"proposal_id":verified.proposal_id, "status":"reviewing",
        "expected_revision":verified.proposal_revision, "idempotency_key":"submit-verified"});
    let call = |arguments: &Value| handle_http_request(&server, &cfg,
        operator_json_post("/operator/v1/edition-proposals/transition", arguments));
    let first = call(&body); assert_eq!(first.status, 200);
    let proposal = response_json(&first)["data"]["proposal"].clone();
    assert_eq!(proposal["status"], "reviewing");
    assert_eq!(proposal["verification_revision"], 1);
    assert_eq!(proposal["review_revision"], 1);
    let repeated = call(&body); assert_eq!(repeated.status, 200);
    assert_eq!(response_json(&repeated)["data"]["proposal"], proposal);
    let mut stale_body = body.clone();
    stale_body["idempotency_key"] = serde_json::json!("stale-submit");
    let stale = call(&stale_body);
    assert_eq!(stale.status, 409);
    assert_eq!(response_json(&stale)["data"]["error"], "REVISION_CONFLICT");
    let forged = call(&serde_json::json!({"proposal_id":verified.proposal_id,"status":"promoted",
        "expected_revision":3,"idempotency_key":"forge-promotion"}));
    assert_eq!(forged.status, 400);
    assert_eq!(calls.load(AtomicOrdering::SeqCst), 0, "metadata never dispatches SQL");
    let records = sink.records(); assert_eq!(records.len(), 8);
    for pair in records[..4].chunks_exact(2) { assert_operator_audit_pair(pair, AuditDecision::Allowed, AuditOutcome::Succeeded); }
    for pair in records[4..].chunks_exact(2) { assert_operator_audit_pair(pair, AuditDecision::Blocked, AuditOutcome::Failed); }
}

#[test]
fn edition_proposals_are_persisted_review_requests_not_replayable_authority() {
    let (auditor, sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(WorkbenchDispatch {
        calls: Arc::clone(&calls),
    }));
    let dir = dashboard_test_dir("edition-proposals");
    let store = Arc::new(
        crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
            .expect("proposal store"),
    );
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        change_proposals: Some(Arc::clone(&store)),
        ..Default::default()
    };

    let draft = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/edition-proposals/draft",
            &serde_json::json!({
                "profile": "stage",
                "child_edition": "synthetic_child",
                "base_edition": "ora$base",
                "objects": ["SYNTHETIC_PACKAGE", "SYNTHETIC_VIEW"]
            }),
        ),
    );
    assert_eq!(draft.status, 200);
    let draft_json = response_json(&draft);
    assert_eq!(
        draft_json["data"]["authority"],
        serde_json::json!("request_only")
    );
    assert_eq!(
        draft_json["data"]["proposal"]["status"],
        serde_json::json!("open")
    );
    assert_eq!(
        draft_json["data"]["proposal"]["coordination_scope"],
        serde_json::json!({
            "coordination_scope": "service_state_store",
            "identity": {"dbid": "synthetic-db", "con_uid": "synthetic-pdb"}
        }),
        "the HTTP JSON draft cannot supply coordination scope; the served dispatcher does"
    );
    let proposal_id = draft_json["data"]["proposal"]["proposal_id"]
        .as_str()
        .expect("proposal id")
        .to_owned();

    let list = handle_http_request(
        &server,
        &cfg,
        operator_json_get("/operator/v1/edition-proposals"),
    );
    assert_eq!(list.status, 200);
    assert_eq!(
        response_json(&list)["data"]["proposals"][0]["proposal_id"],
        serde_json::json!(proposal_id)
    );

    let unverified = handle_http_request(
        &server, &cfg,
        operator_json_post("/operator/v1/edition-proposals/transition", &serde_json::json!({
            "proposal_id": proposal_id, "status": "reviewing", "expected_revision": 0,
            "idempotency_key": "unverified-review",
        })),
    );
    assert_eq!(unverified.status, 400, "legacy drafts cannot manufacture verification");

    let transition = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/edition-proposals/transition",
            &serde_json::json!({
                "proposal_id": proposal_id,
                "status": "withdrawn",
                "expected_revision": 0,
                "idempotency_key": "withdraw-draft"
            }),
        ),
    );
    assert_eq!(transition.status, 200);
    assert_eq!(
        response_json(&transition)["data"]["proposal"]["status"],
        serde_json::json!("withdrawn")
    );

    // A stored request has no apply route and cannot smuggle SQL, a stored
    // verdict, or confirmation into the normal guard/dispatch path. This is
    // the negative SEC-1 proof: review state is never replay authority.
    let attempted_apply = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/edition-proposals/apply",
            &serde_json::json!({
                "proposal_id": proposal_id,
                "sql": "DROP TABLE synthetic_edition_target",
                "stored_verdict": { "danger": "SAFE" },
                "confirm": "forged"
            }),
        ),
    );
    assert_eq!(attempted_apply.status, 404);
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        0,
        "edition request records must never reach dispatch; later guarded apply re-classifies independently"
    );

    let records = sink.records();
    assert_eq!(
        records.len(),
        10,
        "every board read/write attempt is audited"
    );
    assert_operator_audit_pair(
        &records[0..2],
        AuditDecision::Allowed,
        AuditOutcome::Succeeded,
    );
    assert_operator_audit_pair(
        &records[2..4],
        AuditDecision::Allowed,
        AuditOutcome::Succeeded,
    );
    assert_operator_audit_pair(
        &records[4..6],
        AuditDecision::Blocked,
        AuditOutcome::Failed,
    );
    assert_operator_audit_pair(&records[6..8], AuditDecision::Allowed, AuditOutcome::Succeeded);
    assert_operator_audit_pair(&records[8..10], AuditDecision::Blocked, AuditOutcome::Failed);
}

#[test]
fn edition_draft_rejects_client_supplied_pdb_coordination_scope() {
    let (auditor, _sink) = operator_auditor();
    let server = server_with_dispatch(Arc::new(EditionDispatch {
        edition_change_requests: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        calls: Arc::new(AtomicUsize::new(0)),
        profile: "synthetic_stage",
        refusal: None,
    }));
    let dir = dashboard_test_dir("edition-draft-untrusted-scope");
    let store = Arc::new(
        crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
            .expect("proposal store"),
    );
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        change_proposals: Some(store),
        ..Default::default()
    };
    let response = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/edition-proposals/draft",
            &serde_json::json!({
                "profile": "stage",
                "child_edition": "synthetic_child",
                "base_edition": "ora$base",
                "objects": ["SYNTHETIC_VIEW"],
                "coordination_scope": {
                    "coordination_scope": "service_state_store",
                    "identity": {"dbid": "forged-db", "con_uid": "forged-pdb"}
                }
            }),
        ),
    );
    assert_eq!(response.status, 400);
    assert_eq!(
        response_json(&response)["data"]["error"],
        serde_json::json!("invalid_edition_proposal")
    );
}

/// Typed producer for HTTP admission tests. This supplies no Oracle evidence.
struct TestEditionProducer(std::sync::Mutex<oraclemcp_guard::ImpactBindingV1>);

impl Default for TestEditionProducer {
    fn default() -> Self {
        Self(std::sync::Mutex::new(
            crate::edition_executor::test_edition_binding(),
        ))
    }
}

impl crate::edition_executor::EditionBindingProducer for TestEditionProducer {
    fn current(
        &self,
        _proposal: &crate::change_proposal::EditionProposal,
        _target: crate::edition_executor::EditionFlipTarget,
        _context: DispatchContext<'_>,
    ) -> Result<oraclemcp_guard::ImpactBindingV1, ErrorEnvelope> {
        Ok(self.0.lock().unwrap().clone())
    }
}

const EDITION_TEST_CERT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn edition_operator_config() -> HttpTransportConfig {
    HttpTransportConfig {
        mtls_clients: MtlsClientRegistry::from_fingerprints([EDITION_TEST_CERT]),
        operator_authority: OperatorAuthorityPolicy {
            allowed_subjects: vec![format!("mtls:sha256:{EDITION_TEST_CERT}")],
            ..Default::default()
        },
        edition_binding_producer: Some(Arc::new(TestEditionProducer::default())),
        ..Default::default()
    }
}

fn authenticated_edition_post(path: &'static str, body: &Value) -> HttpRequest {
    operator_json_post(path, body)
        .with_peer_cert_fingerprint_sha256(Some(format!("sha256:{EDITION_TEST_CERT}")))
}

struct EditionDispatch {
    edition_change_requests: Arc<std::sync::atomic::AtomicBool>,
    calls: Arc<AtomicUsize>,
    profile: &'static str,
    refusal: Option<ErrorEnvelope>,
}

impl ToolDispatch for EditionDispatch {
    fn dispatch<'a>(
        &'a self,
        _cx: &'a Cx,
        context: DispatchContext<'a>,
        name: &'a str,
        args: Value,
    ) -> DispatchFuture<'a> {
        Box::pin(async move {
            if name != crate::server::OPERATOR_EDITION_INTERNAL_DISPATCH {
                return Outcome::Err(ErrorEnvelope::new(
                    ErrorClass::ForbiddenStatement,
                    "only the private edition command is expected",
                ));
            }
            let owned = context.to_owned_context();
            let review = owned.as_dispatch_context().confirmed_edition_review()
                .expect("only an admitted, consumed review may reach internal edition execution");
            let expected = crate::edition_executor::test_edition_binding();
            assert_eq!(review.binding.decisive_digest(), expected.decisive_digest());
            assert_eq!(review.stage_revision, 1);
            assert!(!review.proposal_id.is_empty());
            self.calls.fetch_add(1, AtomicOrdering::SeqCst);
            if let Some(error) = &self.refusal {
                Outcome::Err(error.clone())
            } else {
                Outcome::Ok(serde_json::json!({"edition": args["edition"], "status": "applied"}))
            }
        })
    }

    fn mcp_surface_state<'a>(
        &'a self,
        _cx: &'a Cx,
        _context: DispatchContext<'a>,
        detail: McpSurfaceDetail,
    ) -> McpSurfaceFuture<'a> {
        Box::pin(async move {
            if self.refusal.is_some() {
                assert_eq!(detail, McpSurfaceDetail::PolicyOnly, "edition refusals require only lane policy");
            }
            Outcome::Ok(Some(McpSurfaceState {
                current_level: OperatingLevel::Admin,
                effective_ceiling: OperatingLevel::Admin,
                max_level: OperatingLevel::Admin,
                protected: false,
                edition_change_requests: self.edition_change_requests.load(AtomicOrdering::SeqCst),
                active_profile: Some(self.profile.to_owned()),
                custom_catalog: McpToolCatalogSnapshot {
                    package_quarantines: Default::default(),
                    generation: 0,
                    tools: Arc::from([]),
                },
                connection: ConnectionStatus::default(),
            }))
        })
    }

    fn service_state_pdb_identity<'a>(
        &'a self,
        _cx: &'a Cx,
        _context: DispatchContext<'a>,
    ) -> crate::server::PdbIdentityScopeFuture<'a> {
        Box::pin(async {
            oraclemcp_db::PdbIdentityScope::ServiceStateStore {
                identity: oraclemcp_db::PdbIdentity {
                    dbid: "synthetic-db".to_owned(),
                    con_uid: "synthetic-pdb".to_owned(),
                },
            }
        })
    }
}

#[test]
fn operator_executor_not_registered_as_mcp_tool() {
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(EditionDispatch {
        edition_change_requests: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        calls: Arc::clone(&calls),
        profile: "synthetic_stage",
        refusal: None,
    }));
    let response = server.run_tool_blocking(
        crate::server::OPERATOR_EDITION_INTERNAL_DISPATCH.to_owned(),
        serde_json::json!({"edition": "SYNTHETIC_CHILD"}),
    );
    assert_eq!(response["isError"], serde_json::json!(true));
    assert_eq!(
        response["structuredContent"]["error_class"],
        serde_json::json!("FORBIDDEN_STATEMENT")
    );
    assert_eq!(calls.load(AtomicOrdering::SeqCst), 0);
}

#[test]
fn edition_merge_and_rollback_use_executor_not_oracle_execute() {
    let (auditor, _sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(EditionDispatch {
        edition_change_requests: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        calls: Arc::clone(&calls),
        profile: "synthetic_stage",
        refusal: None,
    }));
    let dir = dashboard_test_dir("edition-executor-only-route");
    let store = Arc::new(
        crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
            .expect("proposal store"),
    );
    let config = HttpTransportConfig {
        operator_auditor: Some(auditor),
        change_proposals: Some(store),
        ..edition_operator_config()
    };
    // Prepare a verified request through the legal offline state sequence.
    // HTTP effect and audit assertions below cover only the actual route calls.
    let proposal_id = crate::change_proposal::test_reviewed_edition_request(
        config.change_proposals.as_deref().unwrap(), "synthetic_stage", "SYNTHETIC_CHILD", "SYNTHETIC_BASE",
    ).proposal_id;

    for action in ["merge", "rollback"] {
        let path = match action {
            "merge" => "/operator/v1/edition-proposals/merge",
            _ => "/operator/v1/edition-proposals/rollback",
        };
        let preview = handle_http_request(
            &server,
            &config,
            authenticated_edition_post(path, &serde_json::json!({ "proposal_id": proposal_id })),
        );
        assert_eq!(preview.status, 200, "{action} preview");
        let token = response_json(&preview)["data"]["confirmation"]
            .as_str()
            .expect("operator-only confirmation")
            .to_owned();
        let applied = handle_http_request(
            &server,
            &config,
            authenticated_edition_post(
                path,
                &serde_json::json!({ "proposal_id": proposal_id, "confirm": token }),
            ),
        );
        assert_eq!(applied.status, 200, "{action} apply");
        assert_eq!(response_json(&applied)["data"]["status"], "applied");
        assert!(
            response_json(&applied)["data"]
                .get("mcp_response")
                .is_none(),
            "{action} must not use oracle_execute"
        );
    }
    assert_eq!(calls.load(AtomicOrdering::SeqCst), 2);
}

#[test]
fn edition_flip_routes_refuse_non_operator_before_proposal_or_dispatch() {
    // The edition executor is deliberately reachable only through the operator
    // API.  Test both fixed routes directly so a future route-table change
    // cannot accidentally inherit a more permissive browser/workbench path.
    let cfg = HttpTransportConfig::default();
    for path in [
        "/operator/v1/edition-proposals/merge",
        "/operator/v1/edition-proposals/rollback",
    ] {
        let response = handle_http_request(
            &test_server(),
            &cfg,
            operator_json_post(path, &serde_json::json!({ "proposal_id": "synthetic" }))
                .with_peer_loopback(false),
        );
        assert_eq!(
            response.status, 403,
            "{path} must require operator authority"
        );
        assert_eq!(
            response_json(&response)["error"],
            serde_json::json!("operator_authority_required"),
            "{path} must be refused before proposal lookup or edition dispatch"
        );
    }
}

#[test]
fn edition_default_flip_requires_admin_confirmation_reclassification_and_audit() {
    let (auditor, sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(EditionDispatch {
        edition_change_requests: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        calls: Arc::clone(&calls),
        profile: "synthetic_stage",
        refusal: None,
    }));
    let dir = dashboard_test_dir("edition-default-flip");
    let store = Arc::new(
        crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
            .expect("proposal store"),
    );
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        change_proposals: Some(store),
        ..edition_operator_config()
    };

    // Prepare a verified request through the legal offline state sequence.
    // HTTP effect and audit assertions below cover only the actual route calls.
    let proposal_id = crate::change_proposal::test_reviewed_edition_request(
        cfg.change_proposals.as_deref().unwrap(), "synthetic_stage", "SYNTHETIC_CHILD", "SYNTHETIC_BASE",
    ).proposal_id;

    // The first call is a preview. It mints a one-use operator confirmation
    // without sending any statement to the database.
    let merge_preview = handle_http_request(
        &server,
        &cfg,
        authenticated_edition_post(
            "/operator/v1/edition-proposals/merge",
            &serde_json::json!({ "proposal_id": proposal_id }),
        ),
    );
    assert_eq!(merge_preview.status, 200);
    assert_eq!(
        response_json(&merge_preview)["data"]["status"],
        serde_json::json!("preview")
    );
    let merge_token = response_json(&merge_preview)["data"]["confirmation"]
        .as_str()
        .expect("operator confirmation")
        .to_owned();
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        0,
        "missing confirmation must fail before guarded dispatch"
    );

    let merge = handle_http_request(
        &server,
        &cfg,
        authenticated_edition_post(
            "/operator/v1/edition-proposals/merge",
            &serde_json::json!({
                "proposal_id": proposal_id,
                "confirm": merge_token,
                "idempotency_key": "synthetic-edition-merge"
            }),
        ),
    );
    assert_eq!(merge.status, 200);
    let merge_json = response_json(&merge);
    assert_eq!(merge_json["data"]["action"], serde_json::json!("merge"));
    assert_eq!(merge_json["data"]["status"], serde_json::json!("applied"));
    assert_eq!(
        merge_json["data"]["executor_response"]["edition"],
        serde_json::json!("SYNTHETIC_CHILD")
    );
    assert!(
        merge_json["data"].get("mcp_response").is_none(),
        "edition execution must not use oracle_execute or any MCP tool"
    );

    let rollback_preview = handle_http_request(
        &server,
        &cfg,
        authenticated_edition_post(
            "/operator/v1/edition-proposals/rollback",
            &serde_json::json!({ "proposal_id": proposal_id }),
        ),
    );
    assert_eq!(rollback_preview.status, 200);
    let rollback_token = response_json(&rollback_preview)["data"]["confirmation"]
        .as_str()
        .expect("rollback confirmation")
        .to_owned();

    let rollback = handle_http_request(
        &server,
        &cfg,
        authenticated_edition_post(
            "/operator/v1/edition-proposals/rollback",
            &serde_json::json!({
                "proposal_id": proposal_id,
                "confirm": rollback_token,
                "idempotency_key": "synthetic-edition-rollback"
            }),
        ),
    );
    assert_eq!(rollback.status, 200);
    let rollback_json = response_json(&rollback);
    assert_eq!(
        rollback_json["data"]["action"],
        serde_json::json!("rollback")
    );
    assert_eq!(
        rollback_json["data"]["target_edition"],
        serde_json::json!("SYNTHETIC_BASE")
    );
    assert_eq!(
        rollback_json["data"]["rollback_scope"]["changes_default_edition_for"],
        serde_json::json!("new_sessions_only")
    );
    assert_eq!(
        rollback_json["data"]["rollback_scope"]["cannot_restore"],
        serde_json::json!([
            "autonomous transaction effects",
            "sequence increments",
            "trigger side effects"
        ]),
        "rollback must not claim to undo effects that Oracle does not roll back"
    );

    assert_eq!(calls.load(AtomicOrdering::SeqCst), 2);
    let records = sink.records();
    // Four actual preview/apply requests; each has a pending/terminal pair.
    assert_eq!(records.len(), 8);
    for pair in records.chunks_exact(2) {
        assert_operator_audit_pair(pair, AuditDecision::Allowed, AuditOutcome::Succeeded);
    }

}

#[test]
fn edition_default_flip_preserves_the_exact_lane_generation() {
    let (auditor, _sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(EditionDispatch {
        edition_change_requests: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        calls: Arc::clone(&calls),
        profile: "prod",
        refusal: None,
    }));
    let dir = dashboard_test_dir("edition-default-lane-generation");
    let store = Arc::new(
        crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
            .expect("proposal store"),
    );
    let cfg = HttpTransportConfig {
        stateful: true,
        operator_auditor: Some(auditor),
        change_proposals: Some(store),
        session_lifecycle: Some(Arc::new(StaticLaneLifecycle::one_lane())),
        ..edition_operator_config()
    };
    // Prepare a verified request through the legal offline state sequence.
    // HTTP effect and audit assertions below cover only the actual route calls.
    let proposal_id = crate::change_proposal::test_reviewed_edition_request(
        cfg.change_proposals.as_deref().unwrap(), "prod", "SYNTHETIC_CHILD", "SYNTHETIC_BASE",
    ).proposal_id;

    let flip = |generation: Option<u64>, key: &str| {
        let mut body = serde_json::json!({
            "proposal_id": proposal_id,
            "lane_id": "lane-a",
            "idempotency_key": key,
        });
        if let Some(generation) = generation {
            body["lane_generation"] = serde_json::json!(generation);
        }
        handle_http_request(
            &server,
            &cfg,
            authenticated_edition_post("/operator/v1/edition-proposals/merge", &body),
        )
    };

    let missing = flip(None, "edition-generation-missing");
    assert_eq!(missing.status, 400);
    assert_eq!(
        response_json(&missing)["data"]["error"],
        serde_json::json!("operator_lane_generation_required")
    );
    let stale = flip(Some(6), "edition-generation-stale");
    assert_eq!(stale.status, 409);
    assert_eq!(
        response_json(&stale)["data"]["error"],
        serde_json::json!("operator_lane_generation_mismatch")
    );
    assert_eq!(
        calls.load(AtomicOrdering::SeqCst),
        0,
        "missing and stale generations must not enter dispatch"
    );

    let exact = flip(Some(7), "edition-generation-exact");
    assert_eq!(exact.status, 200);
    let exact = response_json(&exact);
    assert_eq!(exact["data"]["lane_id"], serde_json::json!("lane-a"));
    assert_eq!(exact["data"]["lane_generation"], serde_json::json!(7));
    assert_eq!(exact["data"]["status"], serde_json::json!("preview"));
    let token = exact["data"]["confirmation"]
        .as_str()
        .expect("confirmation");
    let applied = handle_http_request(
        &server,
        &cfg,
        authenticated_edition_post(
            "/operator/v1/edition-proposals/merge",
            &serde_json::json!({
                "proposal_id": proposal_id,
                "lane_id": "lane-a", "lane_generation": 7,
                "confirm": token,
            }),
        ),
    );
    assert_eq!(applied.status, 200);
    assert_eq!(
        response_json(&applied)["data"]["status"],
        serde_json::json!("applied")
    );
    assert_eq!(calls.load(AtomicOrdering::SeqCst), 1);
}

#[test]
fn edition_default_flip_refuses_forked_or_replayed_review_state() {
    let (auditor, sink) = operator_auditor();
    let calls = Arc::new(AtomicUsize::new(0));
    let server = server_with_dispatch(Arc::new(EditionDispatch {
        edition_change_requests: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        calls: Arc::clone(&calls),
        profile: "synthetic_stage",
        refusal: None,
    }));
    let dir = dashboard_test_dir("edition-default-fork");
    let store = Arc::new(
        crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
            .expect("proposal store"),
    );
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        change_proposals: Some(store),
        ..edition_operator_config()
    };
    // Prepare a verified request through the legal offline state sequence.
    // HTTP effect and audit assertions below cover only the actual route calls.
    let first_id = crate::change_proposal::test_reviewed_edition_request(
        cfg.change_proposals.as_deref().unwrap(), "synthetic_stage", "SYNTHETIC_CHILD_A", "SYNTHETIC_BASE",
    ).proposal_id;

    // A second independent store may hold the same PDB. Copy its valid,
    // internally consistent record to model board replay after admission.
    let other_root = dir.join("independent-state");
    let other = crate::change_proposal::ChangeProposalStore::open(&other_root).unwrap();
    let competing = crate::change_proposal::test_reviewed_edition_request(
        &other, "synthetic_stage", "SYNTHETIC_CHILD_B", "SYNTHETIC_BASE",
    );
    let filename = format!("{}.json", competing.proposal_id);
    let record = std::fs::read(other_root.join("edition-proposals").join(&filename)).unwrap();
    std::fs::write(dir.join("state").join("edition-proposals").join(filename), record).unwrap();

    // The second non-withdrawn child is ambiguous board state.  Refuse before
    // the confirmation is consumed or a database can report ORA-38807 late.
    let forked = handle_http_request(
        &server,
        &cfg,
        authenticated_edition_post(
            "/operator/v1/edition-proposals/merge",
            &serde_json::json!({
                "proposal_id": first_id,
                "confirm": "synthetic-admin-preview-grant"
            }),
        ),
    );
    assert_eq!(forked.status, 409, "{}", response_json(&forked));
    assert_eq!(
        response_json(&forked)["data"]["error"],
        serde_json::json!("edition_linear_chain_required")
    );

    let forked_rollback = handle_http_request(
        &server,
        &cfg,
        authenticated_edition_post(
            "/operator/v1/edition-proposals/rollback",
            &serde_json::json!({
                "proposal_id": first_id,
                "confirm": "synthetic-rollback-preview-grant"
            }),
        ),
    );
    assert_eq!(forked_rollback.status, 409);
    assert_eq!(
        response_json(&forked_rollback)["data"]["error"],
        serde_json::json!("edition_linear_chain_required"),
        "rollback uses the same no-fork preflight before it can redirect new sessions"
    );
    assert_eq!(calls.load(AtomicOrdering::SeqCst), 0);

    // A caller cannot replay a manufactured verdict or substitute SQL through
    // an otherwise valid request.  Unknown fields are rejected before dispatch,
    // so only the canonical, freshly classified ALTER DATABASE statement exists.
    let replay = handle_http_request(
        &server,
        &cfg,
        authenticated_edition_post(
            "/operator/v1/edition-proposals/merge",
            &serde_json::json!({
                "proposal_id": first_id,
                "confirm": "synthetic-admin-preview-grant",
                "sql": "SELECT 1 FROM dual",
                "stored_verdict": { "required_level": "READ_ONLY" }
            }),
        ),
    );
    assert_eq!(replay.status, 400);
    assert_eq!(calls.load(AtomicOrdering::SeqCst), 0);

    let records = sink.records();
    // All three refused HTTP requests still require both audit records.
    assert_eq!(records.len(), 6);
    for pair in records.chunks_exact(2) {
        assert_operator_audit_pair(pair, AuditDecision::Blocked, AuditOutcome::Failed);
    }

}

#[test]
fn edition_draft_refuses_a_second_live_request_for_the_same_identified_pdb() {
    let (auditor, _sink) = operator_auditor();
    let server = server_with_dispatch(Arc::new(EditionDispatch {
        edition_change_requests: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        calls: Arc::new(AtomicUsize::new(0)),
        profile: "synthetic_stage",
        refusal: None,
    }));
    let dir = dashboard_test_dir("edition-live-pdb-conflict");
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        change_proposals: Some(Arc::new(
            crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
                .expect("proposal store"),
        )),
        ..Default::default()
    };
    let draft = |child: &str| {
        handle_http_request(
            &server,
            &cfg,
            operator_json_post(
                "/operator/v1/edition-proposals/draft",
                &serde_json::json!({
                    "profile": "synthetic_stage",
                    "child_edition": child,
                    "base_edition": "synthetic_base",
                    "objects": ["SYNTHETIC_EDITIONABLE_VIEW"]
                }),
            ),
        )
    };
    assert_eq!(draft("synthetic_child_a").status, 200);
    let conflict = draft("synthetic_child_b");
    assert_eq!(conflict.status, 409);
    assert_eq!(
        response_json(&conflict)["data"]["error"],
        serde_json::json!("pdb_request_already_open")
    );
}

#[test]
fn edition_default_flip_surfaces_a_live_policy_refusal_as_an_audited_block() {
    assert_edition_wire_refusal(ErrorEnvelope::new(
        ErrorClass::PolicyDenied,
        "current operator policy refused the edition change",
    ));
}

#[test]
fn edition_flip_routes_preserve_the_executing_connections_decisive_refusal() {
    use oraclemcp_guard::impact_binding::{DecisiveField, DecisiveRevalidationRefusal};

    let error = DecisiveRevalidationRefusal::Changed {
        field: DecisiveField::ExecutionIdentity,
    }
    .into_envelope();
    assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(
        error.statement_outcome,
        Some(oraclemcp_error::StatementOutcome::NotStarted)
    );
    let detail = error.impact_decisive.as_ref().unwrap();
    assert_eq!(detail.field, "execution_identity");
    assert_eq!(detail.reason, "changed");
    assert_edition_wire_refusal(error);
}

fn assert_edition_wire_refusal(error: ErrorEnvelope) {
    let (auditor, sink) = operator_auditor();
    let server = server_with_dispatch(Arc::new(EditionDispatch {
        edition_change_requests: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        calls: Arc::new(AtomicUsize::new(0)),
        profile: "synthetic_stage",
        refusal: Some(error.clone()),
    }));
    let dir = dashboard_test_dir("edition-default-reclassified-refusal");
    let store = Arc::new(
        crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
            .expect("proposal store"),
    );
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        change_proposals: Some(store),
        ..edition_operator_config()
    };
    // Prepare a verified request through the legal offline state sequence.
    // HTTP effect and audit assertions below cover only the actual route calls.
    let proposal_id = crate::change_proposal::test_reviewed_edition_request(
        cfg.change_proposals.as_deref().unwrap(),
        "synthetic_stage",
        "SYNTHETIC_CHILD",
        "SYNTHETIC_BASE",
    )
    .proposal_id;

    let mut replies = Vec::new();
    for path in [
        "/operator/v1/edition-proposals/merge",
        "/operator/v1/edition-proposals/rollback",
    ] {
        let preview = handle_http_request(
            &server,
            &cfg,
            authenticated_edition_post(path, &serde_json::json!({"proposal_id": proposal_id})),
        );
        assert_eq!(preview.status, 200, "{path} preview");
        let token = response_json(&preview)["data"]["confirmation"]
            .as_str()
            .expect("operator confirmation")
            .to_owned();
        let refused = handle_http_request(
            &server,
            &cfg,
            authenticated_edition_post(
                path,
                &serde_json::json!({
                    "proposal_id": proposal_id, "confirm": token
                }),
            ),
        );
        assert_eq!(refused.status, 409, "{path} apply");
        let body = response_json(&refused);
        assert_eq!(body["data"]["status"], "refused");
        replies.push(body["data"]["executor_response"].clone());
    }
    let expected = serde_json::json!(error);
    assert_eq!(
        replies,
        [expected.clone(), expected],
        "merge and rollback wire refusals"
    );
    let records = sink.records();
    assert_eq!(records.len(), 8);
    for preview_and_refusal in records.chunks_exact(4) {
        assert_operator_audit_pair(
            &preview_and_refusal[..2],
            AuditDecision::Allowed,
            AuditOutcome::Succeeded,
        );
        assert_operator_audit_pair(
            &preview_and_refusal[2..],
            AuditDecision::Blocked,
            AuditOutcome::Failed,
        );
    }
}

fn change_proposals_test_config() -> (OracleMcpServer, HttpTransportConfig, String) {
    let (auditor, _sink) = operator_auditor();
    let dir = dashboard_test_dir("change-proposals-list");
    let store = Arc::new(
        crate::change_proposal::ChangeProposalStore::open(dir.join("state"))
            .expect("proposal store"),
    );
    let cfg = HttpTransportConfig {
        operator_auditor: Some(auditor),
        change_proposals: Some(store),
        ..Default::default()
    };
    let server = test_server();
    let write_sql = "UPDATE accounts SET status = :1 WHERE id = :2";
    let draft = handle_http_request(
        &server,
        &cfg,
        operator_json_post(
            "/operator/v1/change-proposals/draft",
            &serde_json::json!({
                "profile": "prod",
                "author": "agent",
                "title": "Hold account",
                "statements": [{
                    "sql_template": write_sql,
                    "binds": ["HOLD", 42]
                }]
            }),
        ),
    );
    assert_eq!(draft.status, 200);
    let proposal_id = response_json(&draft)["data"]["proposal"]["id"]
        .as_str()
        .expect("proposal id")
        .to_owned();
    (server, cfg, proposal_id)
}

const GRANT_CANARY: &str = "OMCP-CANARY-7731";
const GRANT_SESSION_SECRET: &str = "mcp-session-secret-0042";

fn scoped_grant_fixture(
    binding: oraclemcp_guard::ExecGrantBinding,
) -> oraclemcp_guard::ScopedGrant {
    use oraclemcp_guard::{
        CatalogGeneration, ClosureFingerprints, ColumnIdent, EffectiveCeiling, GrantComparison,
        GrantContainer, GrantLimits, GrantOp, GrantOperand, GrantPredicateV1, GrantTargetIdentity,
        GrantValue, LastDdlTime, ScopedGrant, ScopedGrantRequest,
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
        row_predicate: GrantPredicateV1::new(vec![GrantComparison {
            column: ColumnIdent::new("TENANT").unwrap(),
            op: GrantOp::Eq,
            operand: GrantOperand::Single(GrantValue::text(GRANT_CANARY).unwrap()),
        }]),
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

// Proposal-listing and source-history route coverage stays in a focused sibling
// test document so this operator route-contract suite remains navigable.
include!("tests_operator_proposals.rs");
