use super::*;
use oraclemcp_audit::HmacSha256Key;
use oraclemcp_db::ExecuteOutcome;

fn output_plan(ty: &str, max_bytes: u32, scalar: bool) -> PackageCallPlan {
    let def = oraclemcp_core::parse_tools_file(&format!(r#"[[tool]]
name = "app_output"
description = "Typed bounded output fixture"
routine = {{ owner = "APP", package = "PKG", member = "F", subprogram_id = 1 }}
closure_sha256 = "{}"
args = [{{ oracle_type = "{ty}", direction = "RETURN", bind_name = "result", max_bytes = {max_bytes} }}]
output = {{ scalar = {scalar}, max_rows = 3, max_bytes = 64 }}
"#, "a".repeat(64))).unwrap().remove(0);
    signed_output_plan(def)
}

fn signed_output_plan(mut def: oraclemcp_core::CustomToolDef) -> PackageCallPlan {
    let key = HmacSha256Key::new(b"package-output-unit-key-0123456789".to_vec()).unwrap();
    def.signature = Some(oraclemcp_core::sign(&def, &key));
    let bindings = def.args.clone();
    PackageCallPlan {
        catalog_facts: None,
        approval_action: oraclemcp_core::tools::ApprovalAction::CustomToolCall,
        signed: oraclemcp_core::prepare_package_definition(&def, &key).unwrap(),
        wrapper: PackageCallWrapper {
            sql: "fixed unit wrapper".into(),
            bindings,
        },
        required_level: OperatingLevel::ReadOnly,
        effects: oraclemcp_guard::RoutineEffectsV1::new([]),
        literal_sql: Vec::new(),
        facts_digest: [1; 32],
        callback_digests: Vec::new(),
        ddl_closures: Vec::new(),
        compile_observation: false,
    }
}

fn result(plan: &PackageCallPlan, cell: OracleCell) -> Value {
    package_result(plan, &ExecuteOutcome::new(0, vec![cell])).unwrap()
}

#[test]
fn output_scalar_return() {
    let plan = output_plan("NUMBER", 128, true);
    let number = "9007199254740993.123456789";
    let value = result(&plan, OracleCell::new("NUMBER", Some(number.into())));
    assert_eq!(value["value"], number);
    assert_eq!(value["truncated"], false);
    assert!(value.get("rows").is_none());
}

#[test]
fn output_text_obeys_signed_schema_for_returns_and_out_binds() {
    for ty in ["VARCHAR2", "NVARCHAR2"] {
        for scalar in [true, false] {
            let mut plan = output_plan(ty, 3, scalar);
            if !scalar {
                let mut def = plan.signed.definition().clone();
                def.args[0].direction = PackageArgDirection::Out;
                def.args[0].oracle_name = Some("P_RESULT".into());
                plan = signed_output_plan(def);
            }
            let schema = plan.signed.definition().package_output_schema();
            let validator = jsonschema::validator_for(&schema).unwrap();
            for (text, expected) in [(Some("éé".into()), json!("é")), (None, Value::Null)] {
                let value = result(&plan, OracleCell::new(ty, text));
                let path = if scalar { "/value" } else { "/rows/0/result" };
                assert_eq!(value.pointer(path), Some(&expected));
                assert!(validator.is_valid(&value), "{ty}: {value}");
            }
            let raw = ExecuteOutcome::new(0, vec![OracleCell::binary(ty, vec![0xff])]);
            match package_result(&plan, &raw) {
                Err(error) => {
                    assert_eq!(error.error_class, ErrorClass::RuntimeStateRequired);
                    assert!(error.message.contains(&format!("undecodable text in {ty}")));
                }
                Ok(value) => {
                    assert!(
                        validator.is_valid(&value),
                        "{ty} violated its signed schema: {value}"
                    );
                    panic!("{ty} returned undecodable text as a successful output");
                }
            }
        }
    }
}

#[test]
fn output_scalar_bytes_preserve_utf8_and_full_wire_capacity() {
    let plan = output_plan("VARCHAR2", 3, true);
    let value = result(&plan, OracleCell::new("VARCHAR2", Some("éé".into())));
    assert_eq!(value["value"], "é");
    assert_eq!(value["truncated"], true);
    assert_eq!(
        value["truncations"][0],
        json!({"channel":"result",
        "kind":"SCALAR_BYTE_LIMIT","limit":3,"observed":4})
    );
    let full = "x".repeat(8192);
    let value = result(
        &output_plan("VARCHAR2", 8192, true),
        OracleCell::new("VARCHAR2", Some(full.clone())),
    );
    assert_eq!(value["value"], full);
    assert_eq!(value["truncated"], false);
}

#[test]
fn output_numeric_caps_never_fabricate_a_different_number() {
    let value = result(
        &output_plan("NUMBER", 3, true),
        OracleCell::new("NUMBER", Some("123456".into())),
    );
    assert!(value["value"].is_null());
    assert_eq!(value["truncations"][0]["kind"], "SCALAR_BYTE_LIMIT");
    let value = result(
        &output_plan("NUMBER", 10, true),
        OracleCell::new("NUMBER", Some("12".into())).with_source_length(6),
    );
    assert!(value["value"].is_null());
    assert_eq!(value["truncations"][0]["kind"], "WIRE_VALUE_LIMIT");
    let value = result(
        &output_plan("NVARCHAR2", 128, true),
        OracleCell::new("NVARCHAR2", Some("é".into())).with_source_length(3),
    );
    assert_eq!(value["value"], "é");
    assert_eq!(value["truncations"][0]["limit"], 1);
    assert_eq!(value["truncations"][0]["observed"], 3);
}

#[test]
fn output_raw_and_boolean_are_typed() {
    let value = result(
        &output_plan("RAW", 2, true),
        OracleCell::binary("RAW", vec![1, 2, 3]),
    );
    assert_eq!(value["value"]["data"], "AQI=");
    assert_eq!(value["value"]["byte_length"], 3);
    assert_eq!(value["value"]["truncated"], true);
    assert_eq!(value["truncations"][0]["kind"], "SCALAR_BYTE_LIMIT");
    let plan = output_plan("BOOLEAN", 10, true);
    assert_eq!(
        result(
            &plan,
            OracleCell::new("PL/SQL BOOLEAN", Some("true".into()))
        )["value"],
        true
    );
    assert!(
        package_result(
            &plan,
            &ExecuteOutcome::new(
                0,
                vec![OracleCell::new("PL/SQL BOOLEAN", Some("opaque".into()))]
            )
        )
        .is_err()
    );
}

fn cursor(cap: OutputLimitKind, limit: usize) -> OracleCell {
    OracleCell::structured(
        "REF CURSOR",
        json!({"rows":[{"N":"1"}],"row_count":1,
        "total_bytes":9,"truncated":true,"truncation":OutputTruncation {
            kind:cap,limit,observed:None }}),
    )
}

#[test]
fn output_refcursor_respects_row_cap() {
    let plan = output_plan("REF_CURSOR", 128, false);
    let value = result(&plan, cursor(OutputLimitKind::RowLimit, 3));
    assert_eq!(value["rows"][0]["result"]["truncation"]["limit"], 3);
    assert_eq!(value["truncations"][0]["kind"], "ROW_LIMIT");
    assert_eq!(value["truncated"], true);
    let escaped = OracleCell::structured(
        "REF CURSOR",
        json!({"rows":[{},{},{},{}],"truncated":false}),
    );
    assert!(package_result(&plan, &ExecuteOutcome::new(0, vec![escaped])).is_err());
}

#[test]
fn output_refcursor_respects_byte_cap() {
    let value = result(
        &output_plan("REF_CURSOR", 128, false),
        cursor(OutputLimitKind::ByteLimit, 64),
    );
    assert_eq!(value["truncations"][0]["limit"], 64);
    assert_eq!(value["truncations"][0]["kind"], "BYTE_LIMIT");
    let escaped = OracleCell::structured(
        "REF CURSOR",
        json!({"rows":[{"N":"x".repeat(100)}],
        "truncated":false}),
    );
    assert!(
        package_result(
            &output_plan("REF_CURSOR", 128, false),
            &ExecuteOutcome::new(0, vec![escaped])
        )
        .is_err()
    );
}

#[test]
fn output_refcursor_number_as_string() {
    let mut cell = OracleCell::nested_result("REF CURSOR", Default::default());
    let nested = cell.nested_result.as_mut().unwrap();
    nested.columns = vec!["N".into()];
    nested.rows = vec![oraclemcp_db::OracleRow {
        columns: vec![(
            "N".into(),
            OracleCell::new("NUMBER", Some("9007199254740993".into())),
        )],
    }];
    nested.row_count = 1;
    nested.fetched_count = 1;
    let value = result(&output_plan("REF_CURSOR", 128, false), cell);
    assert_eq!(
        value["rows"][0]["result"]["rows"][0]["N"],
        "9007199254740993"
    );
    assert_eq!(value["truncated"], false);
}

#[test]
fn output_dbms_output_off_by_default() {
    assert!(
        !output_plan("NUMBER", 128, true)
            .signed
            .definition()
            .output
            .dbms_output
            .enabled
    );
    let mut value = result(
        &output_plan("NUMBER", 128, true),
        OracleCell::new("NUMBER", None),
    );
    attach_output(&mut value, None, None);
    assert!(value.get("dbms_output").is_none());
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(async {
            let cx = Cx::current().unwrap();
            let plan = output_plan("NUMBER", 128, true);
            let def = plan.signed.definition();
            let capture = enable_output(&cx, &NoOutputIo(OracleBackend::RustOracle), def)
                .await
                .unwrap();
            assert!(!capture.enabled);
            let (output, observation) =
                read_output(&cx, &NoOutputIo(OracleBackend::RustOracle), def, capture)
                    .await
                    .unwrap();
            assert!(output.is_none() && observation.is_none());
        });
}

#[test]
fn output_dbms_output_bounded_and_flagged_truncated() {
    let mut value = result(
        &output_plan("NUMBER", 128, true),
        OracleCell::new("NUMBER", None),
    );
    attach_output(
        &mut value,
        Some(BoundedDbmsOutput {
            lines: vec!["é".into()],
            bytes: 2,
            truncated: true,
            truncation: Some(OutputTruncation {
                kind: OutputLimitKind::ByteLimit,
                limit: 3,
                observed: Some(4),
            }),
        }),
        None,
    );
    assert_eq!(value["dbms_output"]["lines"], json!(["é"]));
    assert_eq!(value["truncated"], true);
    assert_eq!(value["truncations"][0]["channel"], "DBMS_OUTPUT");
    assert_eq!(value["truncations"][0]["kind"], "BYTE_LIMIT");
}

#[test]
fn optional_output_uncertainty_does_not_swallow_session_errors() {
    assert!(optional_unavailable(&DbError::Execute(
        "DBMS_OUTPUT capture is not supported by this Oracle backend".into()
    )));
    assert!(optional_unavailable(&DbError::ServerExecute(
        "ORA-01031: insufficient privileges".into()
    )));
    assert!(!optional_unavailable(&DbError::ServerExecute(
        "ORA-20000: ORU-10027: buffer overflow".into()
    )));
    assert!(!optional_unavailable(&DbError::ConnectionLost(
        "closed".into()
    )));
}

#[test]
fn output_server_caps_remain_failed_statements_with_typed_evidence() {
    let plan = output_plan("NUMBER", 128, true);
    let mut def = plan.signed.definition().clone();
    def.output.dbms_output.enabled = true;
    def.output.dbms_output.max_bytes = 64;
    for (message, kind, limit) in [
        (
            "ORA-20000: ORU-10027: buffer overflow",
            OutputLimitKind::ServerBufferLimit,
            2000,
        ),
        (
            "ORA-20000: ORU-10028: line length overflow",
            OutputLimitKind::ServerLineLimit,
            32767,
        ),
    ] {
        let error = annotate_output_error(
            ErrorEnvelope::new(ErrorClass::Internal, message)
                .with_ora_code(20000)
                .with_statement_outcome(StatementOutcome::RolledBack),
            &def,
            true,
        );
        assert!(error.is_error);
        assert_eq!(error.statement_outcome, Some(StatementOutcome::RolledBack));
        assert_eq!(
            error.output_truncation,
            Some(OutputTruncation {
                kind,
                limit,
                observed: None
            })
        );
    }
    let error = annotate_output_error(
        ErrorEnvelope::new(ErrorClass::Internal, "unrelated Oracle error").with_ora_code(20000),
        &def,
        true,
    );
    assert!(error.output_truncation.is_none());
    let unavailable_capture = annotate_output_error(
        ErrorEnvelope::new(
            ErrorClass::Internal,
            "ORA-20000: ORU-10027: buffer overflow",
        )
        .with_ora_code(20000),
        &def,
        false,
    );
    assert!(
        unavailable_capture.output_truncation.is_none(),
        "an unavailable ENABLE cannot prove the configured server cap"
    );
}

struct NoOutputIo(OracleBackend);

#[test]
fn output_optional_capture_unavailable_is_observed() {
    asupersync::runtime::RuntimeBuilder::current_thread().build().unwrap().block_on(async {
        let cx=Cx::current().unwrap();
        let mut def=output_plan("NUMBER",128,true).signed.definition().clone();
        def.output.dbms_output.enabled=true;
        let conn=NoOutputIo(OracleBackend::OfficialOracle);
        let capture=enable_output(&cx,&conn,&def).await.unwrap();
        assert!(!capture.enabled);
        let (output,observation)=read_output(&cx,&conn,&def,capture).await.unwrap();
        assert!(output.is_none(),"unknown optional output must not become an empty successful capture");
        assert_eq!(observation,Some(json!({"channel":"DBMS_OUTPUT","status":"unavailable","reason":"optional_capture_capability_unavailable"})));
    });
}

#[test]
fn output_unsupported_backend_types_refuse_activation_before_io() {
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(Box::pin(async {
            let cx = Cx::current().unwrap();
            for ty in [
                "REF_CURSOR",
                "NVARCHAR2",
                "BOOLEAN",
                "BINARY_FLOAT",
                "BINARY_DOUBLE",
                "DATE",
                "TIMESTAMP",
                "RAW",
            ] {
                let plan = output_plan(ty, 128, false);
                let error = collect_package_plan(
                    &cx,
                    &NoOutputIo(OracleBackend::OfficialOracle),
                    &plan.signed,
                    OperatingLevel::Admin,
                    false,
                    false,
                )
                .await
                .unwrap_err();
                assert_eq!(error.error_class, ErrorClass::RuntimeStateRequired, "{ty}");
                assert_eq!(
                    error.statement_outcome,
                    Some(StatementOutcome::NotStarted),
                    "{ty}"
                );
                assert!(
                    error.message.contains("selected Oracle backend"),
                    "{ty}: {error:?}"
                );
                assert!(
                    guard_backend_output(plan.signed.definition(), OracleBackend::RustOracle)
                        .is_ok()
                );
            }
            for ty in ["NUMBER", "VARCHAR2"] {
                assert!(
                    guard_backend_output(
                        output_plan(ty, 128, false).signed.definition(),
                        OracleBackend::OfficialOracle
                    )
                    .is_ok()
                );
            }
        }));
}
#[async_trait::async_trait(?Send)]
impl OracleConnection for NoOutputIo {
    fn backend(&self) -> OracleBackend {
        self.0
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        panic!("masked output reached ping")
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        panic!("masked output reached describe")
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        _sql: &str,
        _binds: &[OracleBind],
    ) -> Result<Vec<oraclemcp_db::OracleRow>, DbError> {
        panic!("masked output reached catalog I/O")
    }
    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        panic!("masked output reached execute")
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        panic!("masked output reached commit")
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        panic!("masked output reached rollback")
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn enable_dbms_output(&self, _cx: &Cx, _bytes: Option<u32>) -> Result<(), DbError> {
        assert_eq!(
            self.0,
            OracleBackend::OfficialOracle,
            "masked/off-by-default capture reached ENABLE"
        );
        Err(DbError::UnsupportedFeature(
            "synthetic optional capture unavailable".into(),
        ))
    }
}

#[test]
fn output_masked_profile_refused_at_execution_for_each_channel() {
    use oraclemcp_core::{PackageArgDef, ParamDef, ParamType};
    asupersync::runtime::RuntimeBuilder::current_thread()
        .build()
        .unwrap()
        .block_on(Box::pin(async {
            let cx = Cx::current().unwrap();
            let dispatcher = OracleDispatcher::new(Box::new(NoOutputIo(OracleBackend::RustOracle)))
                .with_result_masking_policy(Some(oraclemcp_db::ResultMaskingPolicy::new(
                    Vec::new(),
                    true,
                )));
            let state = dispatcher.state.lock(&cx).await.unwrap();
            let binding = grant_binding_for_context(&state, DispatchContext::default());
            let subject = process_audit_subject();
            for channel in [
                "scalar",
                "out",
                "inout",
                "cursor",
                "dbms_output",
                "implicit",
            ] {
                let mut plan = output_plan("NUMBER", 128, false);
                let mut def = plan.signed.definition().clone();
                match channel {
                    "scalar" => def.output.scalar = true,
                    "out" => {
                        def.args[0].direction = PackageArgDirection::Out;
                        def.args[0].oracle_name = Some("PX".into());
                    }
                    "inout" => {
                        def.args = vec![PackageArgDef {
                            direction: PackageArgDirection::InOut,
                            oracle_name: Some("PX".into()),
                            bind_name: "x".into(),
                            oracle_type: PackageOracleType::Number,
                            max_bytes: 128,
                        }];
                        def.params = vec![ParamDef {
                            name: "x".into(),
                            ty: ParamType::Integer,
                            required: true,
                            description: None,
                        }];
                    }
                    "cursor" => def.args[0].oracle_type = PackageOracleType::RefCursor,
                    "dbms_output" => {
                        def.args.clear();
                        def.output.dbms_output.enabled = true;
                    }
                    "implicit" => {
                        def.args.clear();
                        def.implicit_results = true;
                    }
                    _ => unreachable!(),
                }
                let key = HmacSha256Key::new(b"masked-output-definition-key-0123456789".to_vec())
                    .unwrap();
                def.signature = Some(oraclemcp_core::sign(&def, &key));
                plan.signed = oraclemcp_core::prepare_package_definition(&def, &key).unwrap();
                let args = PackageCallArgs {
                    inputs: Vec::new(),
                    wire: Vec::new(),
                    commit: false,
                    confirm: None,
                };
                let ctx = super::super::tests::package_guard_test_context(
                    &dispatcher,
                    &state,
                    &cx,
                    &binding,
                    &subject,
                );
                let (_, material) =
                    package_approval(&plan, &args, ctx.impact_generations, true, Some([13; 32]))
                        .unwrap();
                // Bypass activation and the ordinary dispatcher entirely. The
                // final wire guard must refuse before audit evidence or any I/O.
                let error = run_package_wire(
                    &ctx,
                    state.conn.as_ref(),
                    &plan,
                    &args,
                    &material,
                    None,
                    true,
                )
                .await
                .unwrap_err();
                assert_eq!(
                    error.error_class,
                    ErrorClass::PolicyDenied,
                    "{channel}: {error:?}"
                );
                assert_eq!(
                    error.statement_outcome,
                    Some(StatementOutcome::NotStarted),
                    "{channel}"
                );
                assert!(
                    error.message.contains("CUSTOM_TOOL_MASKED_OUTPUT"),
                    "{channel}"
                );
            }
        }));
}

#[cfg(feature = "plsql-intelligence")]
async fn output_dispatch(
    dispatcher: &dyn ToolDispatch,
    cx: &Cx,
    name: &str,
    args: Value,
) -> Result<Value, ErrorEnvelope> {
    match ToolDispatch::dispatch(dispatcher, cx, DispatchContext::default(), name, args).await {
        Outcome::Ok(value) => Ok(value),
        Outcome::Err(error) => Err(error),
        other => Err(package_unavailable(format!(
            "native output dispatch did not complete: {other:?}"
        ))),
    }
}

#[cfg(feature = "plsql-intelligence")]
async fn output_apply(
    dispatcher: &dyn ToolDispatch,
    cx: &Cx,
    name: &str,
    mut args: Value,
) -> Result<Value, ErrorEnvelope> {
    let value = output_dispatch(dispatcher, cx, name, args.clone()).await?;
    if value["status"] == "confirmation_required" {
        args["confirm"] = value["confirmation_token"].clone();
        output_dispatch(dispatcher, cx, name, args).await
    } else {
        Ok(value)
    }
}

#[cfg(feature = "plsql-intelligence")]
fn run_native_output(case: &str) {
    use oraclemcp_audit::{MemoryAuditSink, SigningKey};
    use oraclemcp_db::{OracleConnectOptions, RustOracleConnection};
    use std::time::{SystemTime, UNIX_EPOCH};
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
    runtime.block_on(Box::pin(async move {
        let cx = Cx::current().unwrap();
        let setup = RustOracleConnection::connect(&cx, options.clone()).await.unwrap();
        let context = oraclemcp_db::read_catalog_resolve_context(&cx, &setup, Default::default(), Default::default()).await.unwrap();
        let owner = context.connected_schema;
        assert!(owner.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'));
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let package = format!("OMCP_O15_{nonce:X}");
        let table = format!("OMCP_OT15_{nonce:X}");
        let outcome: Result<(), String> = Box::pin(async {
            setup.execute(&cx, &format!("CREATE TABLE {owner}.{table} (ID NUMBER)"), &[]).await.map_err(|e| e.to_string())?;
            setup.execute(&cx, &format!("CREATE PACKAGE {owner}.{package} AUTHID DEFINER AS FUNCTION CUR_ROWS RETURN SYS_REFCURSOR; PROCEDURE OUT_IO(PX IN OUT NUMBER, PT OUT VARCHAR2); FUNCTION VALUE_SCALAR RETURN VARCHAR2; PROCEDURE LOG_LINES; PROCEDURE LOG_OVERFLOW; END;"), &[]).await.map_err(|e| e.to_string())?;
            let line = "x".repeat(1000);
            setup.execute(&cx, &format!("CREATE PACKAGE BODY {owner}.{package} AS FUNCTION CUR_ROWS RETURN SYS_REFCURSOR IS C SYS_REFCURSOR; BEGIN OPEN C FOR SELECT 9007199254740993 AS N, LEVEL AS I FROM SYS.DUAL CONNECT BY LEVEL <= 8; RETURN C; END; PROCEDURE OUT_IO(PX IN OUT NUMBER, PT OUT VARCHAR2) IS BEGIN PX := PX+1; PT := 'typed OUT'; END; FUNCTION VALUE_SCALAR RETURN VARCHAR2 IS BEGIN RETURN 'éé'; END; PROCEDURE LOG_LINES IS BEGIN SYS.DBMS_OUTPUT.PUT_LINE('éé'); SYS.DBMS_OUTPUT.PUT_LINE('two'); SYS.DBMS_OUTPUT.PUT_LINE('three'); END; PROCEDURE LOG_OVERFLOW IS BEGIN INSERT INTO {owner}.{table} (ID) VALUES(1); SYS.DBMS_OUTPUT.PUT_LINE('{line}'); SYS.DBMS_OUTPUT.PUT_LINE('{line}'); SYS.DBMS_OUTPUT.PUT_LINE('{line}'); END; END;"), &[]).await.map_err(|e| e.to_string())?;
            let key = HmacSha256Key::new(b"native-output-definition-key-0123456789".to_vec()).unwrap();
            let definitions: Vec<(&str,&str,&str,&str,&str)> = match case {
                "cursor" => vec![
                    ("live_cursor_rows","CUR_ROWS",r#"[{oracle_type="REF_CURSOR",direction="RETURN",bind_name="cursor"}]"#,"[]", "{max_rows=3,max_bytes=512}"),
                    ("live_cursor_bytes","CUR_ROWS",r#"[{oracle_type="REF_CURSOR",direction="RETURN",bind_name="cursor"}]"#,"[]", "{max_rows=8,max_bytes=1}"),
                    ("live_cursor_exact","CUR_ROWS",r#"[{oracle_type="REF_CURSOR",direction="RETURN",bind_name="cursor"}]"#,"[]", "{max_rows=8,max_bytes=512}"),
                ],
                "scalar" => vec![
                    ("live_out_inout","OUT_IO",r#"[{oracle_name="PX",oracle_type="NUMBER",direction="IN_OUT",bind_name="x"},{oracle_name="PT",oracle_type="VARCHAR2",direction="OUT",bind_name="text",max_bytes=128}]"#,r#"[{name="x",type="integer",required=true}]"#,"{}"),
                    ("live_scalar","VALUE_SCALAR",r#"[{oracle_type="VARCHAR2",direction="RETURN",bind_name="text",max_bytes=128}]"#,"[]","{scalar=true}"),
                    ("live_scalar_cap","VALUE_SCALAR",r#"[{oracle_type="VARCHAR2",direction="RETURN",bind_name="text",max_bytes=3}]"#,"[]","{scalar=true}"),
                ],
                "capture" => vec![
                    ("live_capture_pure","VALUE_SCALAR",r#"[{oracle_type="VARCHAR2",direction="RETURN",bind_name="text",max_bytes=128}]"#,"[]","{scalar=true,dbms_output={enabled=true,max_lines=100,max_bytes=100}}"),
                    ("live_capture_off","LOG_LINES","[]","[]","{}"),
                    ("live_capture_lines","LOG_LINES","[]","[]","{dbms_output={enabled=true,max_lines=2,max_bytes=100}}"),
                    ("live_capture_bytes","LOG_LINES","[]","[]","{dbms_output={enabled=true,max_lines=100,max_bytes=3}}"),
                    ("live_capture_overflow","LOG_OVERFLOW","[]","[]","{dbms_output={enabled=true,max_lines=100,max_bytes=64}}"),
                ],
                _ => return Err("unknown native output fixture".into()),
            };
            let count = definitions.len();
            let mut pending = Vec::new();
            for (name,member,args,params,output) in definitions {
                let mut source = oraclemcp_db::mutation_closure::read_mutation_routine_source(&cx,&setup,&owner,&package,"PACKAGE BODY",Some(member)).await.map_err(|e|format!("{member} source: {e:?}"))?;
                source.use_context = oraclemcp_db::mutation_closure::MutationRoutineUse::CustomToolCall;
                let config = format!("[[tool]]\nname=\"{name}\"\ndescription=\"Native signed output fixture\"\nclosure_sha256=\"{}\"\nroutine={{owner=\"{owner}\",package=\"{package}\",member=\"{member}\",subprogram_id={}}}\nargs={args}\nparams={params}\noutput={output}\n", "a".repeat(64), source.subprogram_id.unwrap());
                let mut def = oraclemcp_core::parse_tools_file(&config).map_err(|e|e.to_string())?.remove(0);
                let proof = Box::pin(crate::mutation_closure::EngineMutationEffects.prove_package_call(&cx,&setup,&source,&def.args)).await.map_err(|e|format!("{member} effects: {e:?}"))?;
                def.closure_sha256 = Some(proof.proof.closure_fingerprint);
                def.signature = Some(oraclemcp_core::sign(&def,&key));
                let signed = oraclemcp_core::prepare_package_definition(&def,&key).unwrap();
                if name == "live_capture_pure" {
                    let error = collect_package_plan(&cx,&setup,&signed,OperatingLevel::ReadOnly,false,false).await
                        .err().ok_or("capture's SessionState crossed a READ_ONLY profile ceiling")?;
                    if error.error_class != ErrorClass::PolicyDenied || error.message != "custom routine exceeds the profile ceiling" {
                        return Err(format!("capture configuration must reach the first ceiling gate: {error:?}"));
                    }
                }
                pending.push(signed);
            }
            let connector_options = options.clone();
            let connector: Arc<ProfileConnector> = Arc::new(move |cx,_profile| {
                let options = connector_options.clone();
                Box::pin(async move { Ok(ProfileConnectionBundle::new(Box::new(RustOracleConnection::connect(cx,options).await?), None)) })
            });
            let mut level = SessionLevelState::new(OperatingLevel::ReadWrite,false);
            level.set_current_level(OperatingLevel::ReadWrite).unwrap();
            let auditor = Arc::new(Auditor::new(Box::new(MemoryAuditSink::new()), SigningKey::new("native-output", b"native-output-audit-key-0123456789".to_vec()).unwrap()));
            let primary = RustOracleConnection::connect(&cx,options.clone()).await.map_err(|e|e.to_string())?;
            let oracle = Arc::new(OracleDispatcher::new_switchable_with_custom_tools(Box::new(primary),Some("native-output".into()),level,connector,CustomToolCatalog::with_pending(Vec::new(),pending),None).with_auditor(auditor));
            let dispatcher = oraclemcp_core::LaneRuntime::spawn_default("signed-package-output", oracle.clone());
            let result: Result<(),String> = Box::pin(async {
                let surface = match dispatcher.mcp_surface_state(&cx,DispatchContext::default(),McpSurfaceDetail::LevelOnly).await {
                    Outcome::Ok(Some(surface)) => surface,
                    other => return Err(format!("signed output surface lookup failed: {other:?}")),
                };
                if surface.custom_catalog.tools.len() != count {
                    let state = oracle.state.lock(&cx).await.unwrap();
                    return Err(format!("output activation missing tools: {:?}",state.custom_catalog.package_plans));
                }
                match case {
                    "cursor" => {
                        let rows = output_apply(&dispatcher,&cx,"live_cursor_rows",json!({})).await.map_err(|e|format!("{e:?}"))?;
                        if rows["rows"][0]["cursor"]["row_count"] != 3 || rows["rows"][0]["cursor"]["rows"][0]["N"] != "9007199254740993" || rows["truncations"][0]["kind"] != "ROW_LIMIT" { return Err(format!("cursor row cap/NUMBER output: {rows}")); }
                        let bytes = output_apply(&dispatcher,&cx,"live_cursor_bytes",json!({})).await.map_err(|e|format!("{e:?}"))?;
                        if bytes["rows"][0]["cursor"]["row_count"] != 0 || bytes["truncations"][0]["kind"] != "BYTE_LIMIT" { return Err(format!("cursor byte cap output: {bytes}")); }
                        let exact = output_apply(&dispatcher,&cx,"live_cursor_exact",json!({})).await.map_err(|e|format!("{e:?}"))?;
                        if exact["rows"][0]["cursor"]["row_count"] != 8 || exact["truncated"] != false { return Err(format!("exact cursor exhaustion: {exact}")); }
                    }
                    "scalar" => {
                        let io = output_apply(&dispatcher,&cx,"live_out_inout",json!({"x":41})).await.map_err(|e|format!("{e:?}"))?;
                        if io["rows"][0]["x"] != "42" || io["rows"][0]["text"] != "typed OUT" { return Err(format!("OUT/IN OUT output: {io}")); }
                        let scalar = output_apply(&dispatcher,&cx,"live_scalar",json!({})).await.map_err(|e|format!("{e:?}"))?;
                        if scalar["value"] != "éé" || scalar["truncated"] != false { return Err(format!("scalar output: {scalar}")); }
                        let capped = output_apply(&dispatcher,&cx,"live_scalar_cap",json!({})).await.map_err(|e|format!("{e:?}"))?;
                        if capped["value"] != "é" || capped["truncations"][0]["kind"] != "SCALAR_BYTE_LIMIT" { return Err(format!("scalar cap output: {capped}")); }
                    }
                    "capture" => {
                        let pure = output_apply(&dispatcher,&cx,"live_capture_pure",json!({})).await.map_err(|e|format!("{e:?}"))?;
                        if pure["value"] != "éé" || pure["dbms_output"]["lines"] != json!([]) || pure["truncated"] != false || pure["required_level"] != "READ_WRITE" {
                            return Err(format!("pure routine with bounded capture: {pure}"));
                        }
                        let off = output_apply(&dispatcher,&cx,"live_capture_off",json!({})).await.map_err(|e|format!("{e:?}"))?;
                        if off.get("dbms_output").is_some() { return Err(format!("unsigned capture opt-in: {off}")); }
                        let lines = output_apply(&dispatcher,&cx,"live_capture_lines",json!({})).await.map_err(|e|format!("{e:?}"))?;
                        if lines["dbms_output"]["lines"] != json!(["éé","two"]) || lines["truncations"][0]["kind"] != "LINE_LIMIT" { return Err(format!("line cap output: {lines}")); }
                        let bytes = output_apply(&dispatcher,&cx,"live_capture_bytes",json!({})).await.map_err(|e|format!("{e:?}"))?;
                        if bytes["dbms_output"]["lines"] != json!(["é"]) || bytes["truncations"][0]["kind"] != "BYTE_LIMIT" { return Err(format!("byte cap output: {bytes}")); }
                        let error = output_apply(&dispatcher,&cx,"live_capture_overflow",json!({"commit":true})).await.err().ok_or("buffer overflow was reported as success")?;
                        if error.statement_outcome != Some(StatementOutcome::RolledBack) || serde_json::to_value(&error).unwrap()["output_truncation"]["kind"] != "SERVER_BUFFER_LIMIT" { return Err(format!("buffer overflow did not retain typed rollback/error: {error:?}")); }
                        let count = setup.query_rows(&cx,&format!("SELECT COUNT(*) AS N FROM {owner}.{table}"),&[]).await.map_err(|e|e.to_string())?;
                        if count[0].parse_i64("N") != Some(0) { return Err("buffer overflow committed partial DML".into()); }
                    }
                    _ => unreachable!(),
                }
                Ok(())
            }).await;
            ToolDispatch::close(&dispatcher,&cx,oraclemcp_core::DispatchCloseReason::ServerShutdown).await.map_err(|e|e.message)?;
            result
        }).await;
        for sql in [format!("DROP PACKAGE {owner}.{package}"),format!("DROP TABLE {owner}.{table} PURGE")] {
            if let Err(error) = setup.execute(&cx,&sql,&[]).await {
                assert!([Some(4043),Some(942)].contains(&error.clone().into_envelope().ora_code), "native output fixture cleanup failed: {error}");
            }
        }
        setup.close(&cx).await.unwrap();
        outcome.unwrap();
    }));
}

#[cfg(feature = "plsql-intelligence")]
#[test]
#[ignore = "requires local FREE23 and creates only run-owned package/table fixtures"]
fn custom_tool_live_refcursor_caps() {
    run_native_output("cursor");
}

#[cfg(feature = "plsql-intelligence")]
#[test]
#[ignore = "requires local FREE23 and creates only run-owned package/table fixtures"]
fn custom_tool_live_out_inout() {
    run_native_output("scalar");
}

#[cfg(feature = "plsql-intelligence")]
#[test]
#[ignore = "requires local FREE23 and creates only run-owned package/table fixtures"]
fn custom_tool_live_dbms_output() {
    run_native_output("capture");
}
