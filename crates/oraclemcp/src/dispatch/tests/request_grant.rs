use super::*;
use oraclemcp_audit::{FileAuditSink, SigningKey};

struct Fixture {
    state: Arc<ExecState>,
    dispatcher: OracleDispatcher,
    auditor: Arc<Auditor>,
    log: PathBuf,
    _dir: tempfile::TempDir,
}

fn physical_instance(name: Option<&str>) -> OracleRow {
    semantic_row(&[
        ("DBID", Some("7")),
        ("CON_DBID", Some("88")),
        ("DB_UNIQUE_NAME", Some("TESTDB")),
        ("CON_ID", Some("3")),
        ("CON_NAME", Some("PDB")),
        ("INSTANCE_NAME", name),
        ("INSTANCE_NUMBER", Some("1")),
    ])
}

impl Fixture {
    fn new() -> Self {
        let state = Arc::new(ExecState::default());
        *state.impact_count.lock().unwrap() = Some(3);
        {
            let mut rows = state.impact_catalog_reads.lock().unwrap();
            let text = |keys: &[(&str, Option<&str>)]| semantic_row(keys);
            rows.insert(
                CatalogQueryId::PdbIdentity.spec().sql,
                Ok(vec![text(&[
                    ("CON_ID", Some("3")),
                    ("CON_UID", Some("88")),
                    ("PDB_NAME", Some("PDB")),
                    ("DBID", Some("7")),
                    ("INSTANCE_NAME", Some("test")),
                    ("INSTANCE_NUMBER", Some("1")),
                ])]),
            );
            rows.insert(
                CatalogQueryId::ExecutionIdentity.spec().sql,
                Ok(vec![physical_instance(Some("test"))]),
            );
            rows.insert(
                CatalogQueryId::MutationTarget.spec().sql,
                Ok(vec![text(&[
                    ("OWNER", Some("APP")),
                    ("OBJECT_NAME", Some("T")),
                    ("OBJECT_ID", Some("42")),
                    ("DATA_OBJECT_ID", Some("42")),
                    ("STATUS", Some("VALID")),
                    ("EDITION_NAME", None),
                    ("LAST_DDL_TIME", Some("2026-10-31T00:00:00")),
                ])]),
            );
            rows.insert(
                CatalogQueryId::GrantTargetTable.spec().sql,
                Ok(vec![text(&[
                    ("OWNER", Some("APP")),
                    ("TABLE_NAME", Some("T")),
                    ("PARTITIONED", Some("NO")),
                    ("TEMPORARY", Some("N")),
                    ("IOT_TYPE", None),
                    ("CLUSTER_NAME", None),
                    ("EXTERNAL_COUNT", Some("0")),
                ])]),
            );
            rows.insert(
                CatalogQueryId::EffectRelationColumns.spec().sql,
                Ok(["STATUS", "TENANT_ID"]
                    .iter()
                    .map(|name| {
                        text(&[
                            ("OWNER", Some("APP")),
                            ("TABLE_NAME", Some("T")),
                            ("COLUMN_NAME", Some(*name)),
                            ("DATA_TYPE", Some("VARCHAR2")),
                            ("DATA_LENGTH", Some("64")),
                            ("CHAR_LENGTH", Some("64")),
                        ])
                    })
                    .collect()),
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let private = dir.path().join("audit");
        #[cfg(windows)]
        oraclemcp_audit::create_windows_private_audit_directory(&private).unwrap();
        #[cfg(not(windows))]
        std::fs::create_dir(&private).unwrap();
        let log = private.join("audit.jsonl");
        let auditor = Arc::new(Auditor::new(
            Box::new(FileAuditSink::open(&log).unwrap()),
            SigningKey::new("request", vec![4; 32]).unwrap(),
        ));
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(state.clone())),
            Some("dev".into()),
            SessionLevelState::new(OperatingLevel::ReadWrite, false),
        )
        .with_auditor(Arc::clone(&auditor));
        Self {
            state,
            dispatcher,
            auditor,
            log,
            _dir: dir,
        }
    }
    fn call(&self, args: Value) -> Result<Value, ErrorEnvelope> {
        self.dispatcher.dispatch("oracle_request_grant", args)
    }
}

const CANARY: &str = "tenant-private-canary-2718";
/// Recorded answers with every table fact that a grant needs.
#[cfg(feature = "plsql-intelligence")]
pub(super) fn grant_state() -> Arc<ExecState> {
    Fixture::new().state
}

pub(super) fn preview_for_registry() -> Value {
    Fixture::new()
        .call(request())
        .expect("real grant preview with complete grant catalog")
}

fn request() -> Value {
    json!({"action":"preview","target":{"owner":"APP","table":"T"},"verbs":["UPDATE"],"columns":["STATUS"],
        "predicate":[{"column":"TENANT_ID","op":"eq","value":CANARY}],"max_rows_per_statement":2,"max_statements":3,"max_total_rows":5,"ttl_seconds":300})
}

#[test]
fn request_grant_preview_apply_status_drop_self_confirmation() {
    let f = Fixture::new();
    let preview = f.call(request()).unwrap();
    let impact = &preview["impact"];
    for field in [
        "rows",
        "dependents",
        "effects",
        "sast",
        "cost",
        "locks",
        "reversibility",
    ] {
        assert!(impact[field]["status"].is_string(), "{field}");
    }
    assert_eq!(impact["rows"]["value"]["value"], 3);
    assert_eq!(
        f.call(json!({"action":"status"})).unwrap()["grants"],
        json!([])
    );
    let token = preview["confirm"].as_str().unwrap();
    let before_apply = unix_now_seconds();
    let applied = f.call(json!({"action":"apply","confirm":token})).unwrap();
    assert_eq!(applied["scope_digest"], preview["scope_digest"]);
    assert_eq!(applied["approved_by"], "agent_self_confirmation");
    assert_eq!(applied["ttl_seconds"], 300);
    assert!(
        (before_apply + 300..=unix_now_seconds() + 300)
            .contains(&applied["expires_at_unix_seconds"].as_u64().unwrap())
    );
    let reference = applied["grant"].as_str().unwrap();
    assert!(reference.starts_with("sgr1."));
    let before = f.state.queried.lock().unwrap().len();
    assert!(f.call(json!({"action":"apply","confirm":token})).is_err());
    let status = f.call(json!({"action":"status"})).unwrap();
    assert_eq!(f.state.queried.lock().unwrap().len(), before);
    assert_eq!(status["grants"][0]["scope"]["columns"], json!(["STATUS"]));
    assert_eq!(status["grants"][0]["remaining_rows"], 5);
    assert_eq!(status["grants"][0]["grant"], reference);
    let dropped = f.call(json!({"action":"drop","grant":reference})).unwrap();
    let revoked = f.call(json!({"action":"status"})).unwrap();
    assert_eq!(revoked["grants"][0]["state"], "revoked");
    assert_eq!(revoked["grants"][0]["scope"], status["grants"][0]["scope"]);
    let e = f
        .dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":"UPDATE APP.T SET STATUS='ok'","scoped_grant":reference}),
        )
        .unwrap_err();
    assert!(e.message.contains("GRANT_REVOKED"), "{e:?}");
    assert!(
        f.state
            .executed
            .lock()
            .unwrap()
            .iter()
            .all(|(sql, _)| !sql.contains("UPDATE APP.T"))
    );
    for reply in [preview, applied, status, dropped, revoked] {
        assert_eq!(reply["approval_mode"], "self_confirmation");
        assert!(!reply.to_string().contains(CANARY));
    }
    let audit = std::fs::read_to_string(f.log).unwrap();
    assert!(!audit.contains(CANARY));
    let mut actions = vec![];
    for line in audit.lines() {
        let record: oraclemcp_audit::AuditRecord = serde_json::from_str(line).unwrap();
        assert!(record.hash_is_valid());
        if let Some(req) = record.db_evidence.and_then(|db| db.grant_request) {
            assert_eq!(req.approval_mode, "self_confirmation");
            actions.push(req.action);
        }
    }
    assert_eq!(actions, ["preview", "apply", "drop"]);
}

/// Bead a4h1c: the MCP status reply redacts every operand kind (None, Single,
/// a multi-value IN list, both Range bounds) and keeps the predicate structure.
#[test]
fn request_grant_status_redacts_every_operand_kind() {
    const LIST: [&str; 3] = [
        "tenant-list-canary-a31",
        "tenant-list-canary-b32",
        "tenant-list-canary-c33",
    ];
    const LOW: &str = "tenant-range-canary-lo41";
    const HIGH: &str = "tenant-range-canary-up42";
    let f = Fixture::new();
    let mut args = request();
    args["predicate"] = json!([
        {"column":"TENANT_ID","op":"is_not_null"},
        {"column":"TENANT_ID","op":"eq","value":CANARY},
        {"column":"TENANT_ID","op":"in","values":LIST},
        {"column":"TENANT_ID","op":"between","low":LOW,"high":HIGH},
    ]);
    let preview = f.call(args).unwrap();
    let token = preview["confirm"].as_str().unwrap();
    let applied = f.call(json!({"action":"apply","confirm":token})).unwrap();
    let status = f.call(json!({"action":"status"})).unwrap();
    for reply in [&preview, &applied, &status] {
        let raw = reply.to_string();
        for canary in [CANARY, LOW, HIGH, "canary"].into_iter().chain(LIST) {
            assert!(!raw.contains(canary), "{canary} leaked into {raw}");
        }
    }
    assert_eq!(
        status["grants"][0]["scope"]["row_predicate"],
        "TENANT_ID IS NOT NULL AND TENANT_ID = <redacted:TEXT> AND TENANT_ID IN \
         (<redacted:TEXT>, <redacted:TEXT>, <redacted:TEXT>) AND TENANT_ID BETWEEN \
         <redacted:TEXT> AND <redacted:TEXT>"
    );
    let audit = std::fs::read_to_string(&f.log).unwrap();
    assert!(!audit.contains("canary"), "{audit}");
}

/// The dashboard path end to end inside one process: a real dispatcher issues
/// a grant through `oracle_request_grant`, the operator lists and revokes it
/// over the operator HTTP API, and the agent's next use is refused.
#[test]
fn operator_http_revoke_refuses_the_agents_next_use() {
    use oraclemcp_core::{
        HttpRequest, HttpTransportConfig, ScopedGrantRegistry, handle_http_request,
    };
    let registry = Arc::new(ScopedGrantRegistry::default());
    let mut f = Fixture::new();
    f.dispatcher = f.dispatcher.with_scoped_grant_registry(&registry);
    let preview = f.call(request()).unwrap();
    let applied = f
        .call(json!({"action":"apply","confirm":preview["confirm"]}))
        .unwrap();
    let reference = applied["grant"].as_str().unwrap().to_owned();

    let server = oraclemcp_core::OracleMcpServer::new(
        "test",
        crate::registry::tool_registry(),
        oraclemcp_core::CapabilitiesReport::new(
            "test",
            Vec::new(),
            OperatingLevel::ReadOnly,
            oraclemcp_core::FeatureTiers {
                live_db: true,
                engine: false,
                http_transport: true,
            },
        ),
        Arc::new(OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::new(ExecState::default()))),
            Some("dev".into()),
            SessionLevelState::new(OperatingLevel::ReadOnly, false),
        )),
    );
    let config = HttpTransportConfig {
        operator_auditor: Some(Arc::clone(&f.auditor)),
        scoped_grants: Some(Arc::clone(&registry)),
        ..Default::default()
    };
    let operator = |method: &str, path: &str, body: Value| {
        let response = handle_http_request(
            &server,
            &config,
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
            .with_peer_loopback(true),
        );
        let text = String::from_utf8(response.body.clone()).unwrap();
        (response.status, text)
    };

    let (status, listed) = operator("GET", "/operator/v1/grants", Value::Null);
    assert_eq!(status, 200, "{listed}");
    assert!(!listed.contains(CANARY), "{listed}");
    assert!(
        !listed.contains(&reference),
        "signed reference leaked: {listed}"
    );
    let listed: Value = serde_json::from_str(&listed).unwrap();
    let row = &listed["data"]["grants"][0];
    assert_eq!(listed["data"]["grants"].as_array().unwrap().len(), 1);
    assert_eq!(row["approval_mode"], "self_confirmation");
    assert_eq!(row["target"]["owner"], "APP");
    assert_eq!(row["columns"], json!(["STATUS"]));
    assert!(row["predicate"].as_str().unwrap().contains("<redacted:"));
    assert_eq!(row["scope_digest"], applied["scope_digest"]);

    let (status, revoked) = operator(
        "POST",
        "/operator/v1/grants/revoke",
        json!({"grant_id": row["grant_id"]}),
    );
    assert_eq!(status, 200, "{revoked}");

    let e = f
        .dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":"UPDATE APP.T SET STATUS='ok'","scoped_grant":reference}),
        )
        .unwrap_err();
    assert!(e.message.contains("GRANT_REVOKED"), "{e:?}");
    assert!(
        f.state
            .executed
            .lock()
            .unwrap()
            .iter()
            .all(|(sql, _)| !sql.contains("UPDATE APP.T"))
    );
    let status = f.call(json!({"action":"status"})).unwrap();
    assert_eq!(status["grants"][0]["state"], "revoked");

    let audit = std::fs::read_to_string(&f.log).unwrap();
    assert!(!audit.contains(CANARY));
    let mut drops = vec![];
    for line in audit.lines() {
        let record: oraclemcp_audit::AuditRecord = serde_json::from_str(line).unwrap();
        assert!(record.hash_is_valid());
        if let Some(req) = record
            .db_evidence
            .as_ref()
            .and_then(|db| db.grant_request.as_ref())
            && req.action == "drop"
        {
            drops.push((record.tool.clone(), req.clone()));
        }
    }
    assert_eq!(drops.len(), 1);
    assert_eq!(drops[0].0, "oracle_request_grant");
    assert_eq!(drops[0].1.approval_mode, "self_confirmation");
    assert_eq!(
        drops[0].1.scope_digest,
        applied["scope_digest"].as_str().unwrap()
    );
}

#[test]
fn require_impact_grant_preview_reports_coverage_and_rate_excludes_apply_and_status() {
    let mut f = Fixture::new();
    let config = OracleMcpConfig::from_toml_str(
        "[[profiles]]\nname='dev'\nconnect_string='synthetic/service'\nmax_level='READ_WRITE'\nrequire_impact=true\npreview_rate_per_minute=1",
    ).unwrap();
    f.dispatcher = f
        .dispatcher
        .with_profile_drain_state(ProfileDrainState::from_config(config));
    let preview = f.call(request()).unwrap();
    let coverage = &preview["strict_impact"];
    for field in ["rows", "effects", "locks", "reversibility"] {
        assert!(
            coverage["checked"]
                .as_array()
                .unwrap()
                .contains(&json!(field)),
            "{field}"
        );
    }
    assert!(
        coverage["not_covered"]
            .as_array()
            .unwrap()
            .contains(&json!("cost"))
    );
    let calls = f.state.queried.lock().unwrap().len();
    assert_eq!(
        f.call(request()).unwrap_err().error_class,
        ErrorClass::RateLimited
    );
    assert_eq!(f.state.queried.lock().unwrap().len(), calls);
    assert_eq!(
        f.call(json!({"action":"status"})).unwrap()["grants"],
        json!([])
    );
    let applied = f
        .call(json!({"action":"apply","confirm":preview["confirm"]}))
        .unwrap();
    assert_eq!(applied["approved_by"], "agent_self_confirmation");
    assert_eq!(
        f.call(json!({"action":"drop","grant":applied["grant"]}))
            .unwrap()["revoked"],
        true
    );
}

#[test]
fn request_grant_schema_distinguishes_the_four_actions() {
    let tool = crate::registry::tool_registry()
        .tools
        .into_iter()
        .find(|t| t.name == "oracle_request_grant")
        .unwrap();
    let schema = jsonschema::validator_for(tool.input_schema.as_ref().unwrap()).unwrap();
    let mut repeated = request();
    repeated["action"] = json!("apply");
    repeated["confirm"] = json!("preview-token");
    for allowed in [
        request(),
        repeated,
        json!({"action":"apply","confirm":"preview-token"}),
        json!({"action":"status"}),
        json!({"action":"drop","grant":"signed-ref"}),
    ] {
        assert!(schema.is_valid(&allowed), "{allowed}");
    }
    let fixture = Fixture::new();
    for invalid in [
        json!({"action":"preview"}),
        json!({"action":"apply"}),
        json!({"action":"apply","confirm":"token","columns":["STATUS"]}),
        json!({"action":"status","grant":"ref"}),
        json!({"action":"drop"}),
        json!({"action":"drop","grant":"ref","ttl_seconds":1}),
    ] {
        assert!(!schema.is_valid(&invalid), "{invalid}");
        assert!(fixture.call(invalid).is_err());
    }
    assert!(fixture.state.queried.lock().unwrap().is_empty());
}

#[test]
fn request_grant_counts_each_requested_verb_before_approval() {
    for (verbs, columns) in [
        (vec!["DELETE"], vec![]),
        (vec!["DELETE", "UPDATE"], vec!["STATUS"]),
    ] {
        let f = Fixture::new();
        let mut proposal = request();
        proposal["verbs"] = json!(verbs);
        proposal["columns"] = json!(columns);
        let preview = f.call(proposal).unwrap();
        assert_eq!(preview["impact"]["rows"]["value"]["value"], 3);
        let counts = f
            .state
            .queried
            .lock()
            .unwrap()
            .iter()
            .filter(|sql| {
                sql.contains("impact_probe") && sql.to_ascii_uppercase().contains("SELECT COUNT(*)")
            })
            .count();
        assert_eq!(counts, verbs.len());
        let installed = f
            .call(json!({"action":"apply","confirm":preview["confirm"]}))
            .unwrap();
        assert!(installed["grant"].as_str().unwrap().starts_with("sgr1."));
    }
}

#[test]
fn request_grant_preflight_invalid_and_protected_do_no_oracle_io() {
    let f = Fixture::new();
    for a in [
        json!({"action":"apply"}),
        json!({"action":"apply","confirm":"wrong"}),
        json!({"action":"preview","token":"wrong"}),
    ] {
        assert!(f.call(a).is_err());
    }
    for verb in ["INSERT", "MERGE"] {
        let mut a = request();
        a["verbs"] = json!([verb]);
        assert!(f.call(a).unwrap_err().message.contains("GRANT_VERB"));
    }
    assert!(f.state.queried.lock().unwrap().is_empty());
    let d = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(f.state.clone())),
        Some("protected".into()),
        SessionLevelState::new(OperatingLevel::ReadOnly, true),
    );
    assert!(
        d.dispatch("oracle_request_grant", request())
            .unwrap_err()
            .message
            .contains("GRANT_PROTECTED_PROFILE")
    );
    assert!(f.state.queried.lock().unwrap().is_empty());
}

#[test]
fn request_grant_revalidate_rows_and_refuse_unknown_count() {
    let f = Fixture::new();
    let preview = f.call(request()).unwrap();
    let token = preview["confirm"].as_str().unwrap();
    let mut other = request();
    other["action"] = json!("apply");
    other["confirm"] = json!(token);
    other["predicate"][0]["value"] = json!("another-value");
    let n = f.state.queried.lock().unwrap().len();
    assert_eq!(
        f.call(other).unwrap_err().error_class,
        ErrorClass::RepreviewRequired
    );
    assert_eq!(f.state.queried.lock().unwrap().len(), n);
    *f.state.impact_count.lock().unwrap() = Some(4);
    assert_eq!(
        f.call(json!({"action":"apply","confirm":token}))
            .unwrap_err()
            .error_class,
        ErrorClass::RepreviewRequired
    );
    *f.state.impact_read_error.lock().unwrap() = Some(DbError::Query("count unavailable".into()));
    let unavailable = f.call(request()).unwrap_err();
    assert_eq!(
        unavailable.error_class,
        ErrorClass::ImpactDecisiveUnavailable
    );
    assert_eq!(unavailable.impact_decisive.unwrap().field, "rows");
    assert_eq!(
        unavailable.statement_outcome,
        Some(StatementOutcome::NotStarted)
    );
    assert_eq!(
        f.call(json!({"action":"status"})).unwrap()["grants"],
        json!([])
    );
}

#[test]
fn request_grant_count_without_an_scn_observation_refuses_preview() {
    let f = Fixture::new();
    for query in [
        CatalogQueryId::CurrentScn,
        CatalogQueryId::DmlRowsCurrentScn,
    ] {
        f.state.impact_catalog_reads.lock().unwrap().insert(
            query.spec().sql,
            Err(DbError::Query("ORA-01031: insufficient privileges".into())),
        );
    }
    let failure = f.call(request()).unwrap_err();
    assert_eq!(failure.error_class, ErrorClass::ImpactDecisiveUnavailable);
    let detail = failure.impact_decisive.unwrap();
    assert_eq!(
        (detail.field.as_str(), detail.reason.as_str()),
        ("rows", "flashback_capability_unavailable")
    );
    assert_eq!(
        f.call(json!({"action":"status"})).unwrap()["grants"],
        json!([])
    );
}

#[test]
fn request_grant_apply_reobserves_physical_instance_and_refuses_missing_identity() {
    let f = Fixture::new();
    let preview = f.call(request()).unwrap();
    let expected =
        oraclemcp_db::catalog_facts::execution_identity(&[physical_instance(Some("test"))])
            .unwrap();
    let observed = &preview["impact"]["binding"]["decisive"]["action_fields"]["execution_identity"];
    assert_eq!(observed, &json!({"status":"computed","value":expected}));
    let query = CatalogQueryId::ExecutionIdentity.spec().sql;
    let is_count = |sql: &String| {
        sql.contains("impact_probe") && sql.to_ascii_uppercase().contains("SELECT COUNT(*)")
    };
    assert!(f.state.queried.lock().unwrap().iter().any(is_count));
    f.state.queried.lock().unwrap().clear();
    f.state
        .impact_catalog_reads
        .lock()
        .unwrap()
        .insert(query, Ok(vec![physical_instance(Some("replacement"))]));
    let drift = f
        .call(json!({"action":"apply","confirm":preview["confirm"]}))
        .unwrap_err();
    assert_eq!(drift.error_class, ErrorClass::RepreviewRequired);
    assert!(
        !f.state.queried.lock().unwrap().iter().any(is_count),
        "destination drift must refuse before the target COUNT"
    );
    f.state
        .impact_catalog_reads
        .lock()
        .unwrap()
        .insert(query, Ok(vec![physical_instance(None)]));
    for args in [
        request(),
        json!({"action":"apply","confirm":preview["confirm"]}),
    ] {
        let unavailable = f.call(args).unwrap_err();
        assert_eq!(
            unavailable.error_class,
            ErrorClass::ImpactDecisiveUnavailable
        );
        assert_eq!(
            unavailable.impact_decisive.unwrap().field,
            "execution_identity"
        );
    }
    assert!(!f.state.queried.lock().unwrap().iter().any(is_count));
    assert_eq!(
        f.call(json!({"action":"status"})).unwrap()["grants"],
        json!([])
    );
}

#[test]
fn request_grant_changed_enabled_update_trigger_requires_repreview() {
    let f = Fixture::new();
    let preview = f.call(request()).unwrap();
    let trigger = semantic_row(&[
        ("OWNER", Some("APP")),
        ("TRIGGER_NAME", Some("T_AU")),
        ("TABLE_OWNER", Some("APP")),
        ("TABLE_NAME", Some("T")),
        ("BASE_OBJECT_TYPE", Some("TABLE")),
        ("COLUMN_NAME", None),
        ("TRIGGER_TYPE", Some("AFTER EACH ROW")),
        ("TRIGGERING_EVENT", Some("UPDATE")),
        ("STATUS", Some("ENABLED")),
        ("WHEN_CLAUSE", None),
        ("ACTION_TYPE", Some("PL/SQL")),
    ]);
    f.state.impact_catalog_reads.lock().unwrap().insert(
        CatalogQueryId::MutationTriggers.spec().sql,
        Ok(vec![trigger]),
    );
    let error = f
        .call(json!({"action":"apply","confirm":preview["confirm"]}))
        .unwrap_err();
    assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
    let preview_error = f.call(request()).unwrap_err();
    assert_eq!(preview_error.error_class, ErrorClass::PolicyDenied);
    assert_eq!(preview_error.message, "GRANT_USER_DML_TRIGGER");
    assert_eq!(
        f.call(json!({"action":"status"})).unwrap()["grants"],
        json!([])
    );
}

#[test]
fn request_grant_visibility_and_oauth_ceiling_match_direct_dispatch() {
    use super::write_authorization::listed_execute_tools;
    let visible = |level| {
        listed_execute_tools(level)
            .iter()
            .any(|name| name == "oracle_request_grant")
    };
    assert!(visible(SessionLevelState::new(
        OperatingLevel::ReadWrite,
        false
    )));
    assert!(!visible(SessionLevelState::new(
        OperatingLevel::Admin,
        true
    )));
    let mut scoped = SessionLevelState::new(OperatingLevel::ReadWrite, false);
    scoped.apply_scope_ceiling(OperatingLevel::ReadOnly);
    assert!(!visible(scoped));
    let f = Fixture::new();
    let scope = scope_grant("oracle:read");
    let refusal = f
        .dispatcher
        .dispatch_with_context(
            "oracle_request_grant",
            request(),
            DispatchContext::with_scope_grant(&scope),
        )
        .unwrap_err();
    assert!(
        refusal.message.contains("GRANT_ABOVE_CEILING"),
        "{refusal:?}"
    );
    assert!(f.state.queried.lock().unwrap().is_empty());
}
