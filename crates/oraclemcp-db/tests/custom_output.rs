//! Native output-cap checks; the full signed tool flow is tested by the server.
use oraclemcp_db::{
    OracleConnection, OracleRoutineArg, QueryCaps, SerializeOptions, serialize_cell,
};

#[test]
fn cursor_output_requires_bounded_nonzero_caps() {
    assert_eq!(QueryCaps::MAX_ROWS, 5_000);
    assert_eq!(QueryCaps::MAX_RESULT_BYTES, 25 * 1024 * 1024);
    assert!(
        OracleRoutineArg::ref_cursor(QueryCaps {
            max_rows: 5_000,
            max_result_bytes: 25 * 1024 * 1024,
        })
        .is_ok()
    );
    for caps in [
        QueryCaps {
            max_rows: 0,
            max_result_bytes: 10,
        },
        QueryCaps {
            max_rows: 1,
            max_result_bytes: 0,
        },
        QueryCaps {
            max_rows: 5_001,
            max_result_bytes: 10,
        },
        QueryCaps {
            max_rows: 1,
            max_result_bytes: 25 * 1024 * 1024 + 1,
        },
    ] {
        assert!(OracleRoutineArg::ref_cursor(caps).is_err());
    }
}

#[test]
#[ignore = "requires the local FREE23 lab"]
fn native_refcursor_output_uses_query_caps_and_number_strings() {
    use oraclemcp_db::{OracleConnectOptions, RustOracleConnection};
    let options = OracleConnectOptions {
        connect_string: std::env::var("ORACLEMCP_TEST_DSN").unwrap(),
        username: Some(std::env::var("ORACLEMCP_TEST_USER").unwrap()),
        password: Some(std::env::var("ORACLEMCP_TEST_PASSWORD").unwrap()),
        ..Default::default()
    };
    assert!(options.connect_string.starts_with("localhost:1523/"));
    let reactor = asupersync::runtime::reactor::create_reactor().unwrap();
    let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
        .with_reactor(reactor)
        .build()
        .unwrap();
    runtime.block_on(Box::pin(async move {
        let cx = asupersync::Cx::current().unwrap();
        let conn = RustOracleConnection::connect(&cx, options).await.unwrap();
        let sql = "BEGIN OPEN :1 FOR SELECT LEVEL AS N, 'row' AS LABEL FROM SYS.DUAL CONNECT BY LEVEL <= 8; END;";
        let outcome: Result<(), String> = async {
            let result = conn.call_routine(&cx, sql, &[OracleRoutineArg::ref_cursor(QueryCaps { max_rows: 3, max_result_bytes: 1024 }).unwrap()]).await.map_err(|e|e.to_string())?;
            let cells = result.out_binds();
            if cells.len() != 1 { return Err(format!("cursor output count {}", cells.len())); }
            let value = serialize_cell(&cells[0], &SerializeOptions::default());
            assert_eq!(value["row_count"], 3);
            assert_eq!(value["rows"][0]["N"], "1");
            assert_eq!(value["truncated"], true);
            assert_eq!(value["truncation"]["kind"], "ROW_LIMIT");
            let result = conn.call_routine(&cx, sql, &[OracleRoutineArg::ref_cursor(QueryCaps { max_rows: 8, max_result_bytes: 1 }).unwrap()]).await.map_err(|e|e.to_string())?;
            let value = serialize_cell(&result.out_binds()[0], &SerializeOptions::default());
            assert_eq!(value["row_count"], 0);
            assert_eq!(value["error"]["type"], "ROW_TOO_LARGE");
            assert_eq!(value["truncation"]["kind"], "BYTE_LIMIT");
            let result = conn.call_routine(&cx, sql, &[OracleRoutineArg::ref_cursor(QueryCaps { max_rows: 8, max_result_bytes: 1024 }).unwrap()]).await.map_err(|e|e.to_string())?;
            let value = serialize_cell(&result.out_binds()[0], &SerializeOptions::default());
            assert_eq!(value["row_count"], 8);
            assert_eq!(value["truncated"], false, "exact cursor exhaustion must be complete");
            assert!(value.get("truncation").is_none());
            let result = conn.call_routine(&cx,
                "DECLARE C SYS_REFCURSOR; BEGIN :1 := C; END;",
                &[OracleRoutineArg::ref_cursor(QueryCaps { max_rows: 1, max_result_bytes: 1 }).unwrap()]
            ).await.map_err(|e|e.to_string())?;
            assert_eq!(result.out_binds().len(), 1);
            assert!(serialize_cell(&result.out_binds()[0], &SerializeOptions::default()).is_null(),
                "an unopened REF CURSOR is a typed NULL, not an invalid fetch handle");
            conn.enable_dbms_output(&cx, Some(2_000)).await.map_err(|e| e.to_string())?;
            conn.execute(&cx, "BEGIN SYS.DBMS_OUTPUT.PUT_LINE('a'); SYS.DBMS_OUTPUT.PUT_LINE('b'); END;", &[]).await.map_err(|e|e.to_string())?;
            let exact = conn.read_bounded_dbms_output(&cx, 2, 2).await.map_err(|e|e.to_string())?;
            assert_eq!(exact.lines, ["a", "b"]);
            assert!(!exact.truncated, "exact exhaustion must not report truncation");
            conn.execute(&cx, "BEGIN SYS.DBMS_OUTPUT.PUT_LINE('a'); SYS.DBMS_OUTPUT.PUT_LINE('b'); SYS.DBMS_OUTPUT.PUT_LINE('c'); END;", &[]).await.map_err(|e|e.to_string())?;
            let lines = conn.read_bounded_dbms_output(&cx, 2, 10).await.map_err(|e|e.to_string())?;
            assert_eq!(lines.lines, ["a", "b"]);
            assert_eq!(lines.truncation.unwrap().kind, oraclemcp_db::OutputLimitKind::LineLimit);
            conn.execute(&cx, "BEGIN SYS.DBMS_OUTPUT.PUT_LINE('éé'); END;", &[]).await.map_err(|e|e.to_string())?;
            let bytes = conn.read_bounded_dbms_output(&cx, 2, 3).await.map_err(|e|e.to_string())?;
            assert_eq!(bytes.lines, ["é"]);
            assert_eq!(bytes.bytes, 2);
            assert_eq!(bytes.truncation.unwrap().kind, oraclemcp_db::OutputLimitKind::ByteLimit);
            for line in ["abcd", "abcde"] {
                conn.execute(&cx, "BEGIN SYS.DBMS_OUTPUT.PUT_LINE(:1); END;",
                    &[oraclemcp_db::OracleBind::String(line.into())]).await.map_err(|e|e.to_string())?;
                let output = conn.read_bounded_dbms_output(&cx, 2, 3).await.map_err(|e|e.to_string())?;
                assert_eq!(output.lines, ["abc"], "{line}");
                assert_eq!(output.bytes, 3);
                assert!(output.truncated);
                assert_eq!(output.truncation.unwrap().kind, oraclemcp_db::OutputLimitKind::ByteLimit);
            }
            conn.execute(&cx, "BEGIN SYS.DBMS_OUTPUT.PUT_LINE('a'); SYS.DBMS_OUTPUT.PUT_LINE('bcdef'); END;", &[]).await.map_err(|e|e.to_string())?;
            let output = conn.read_bounded_dbms_output(&cx, 1, 3).await.map_err(|e|e.to_string())?;
            assert_eq!(output.lines, ["a"]);
            assert!(output.truncated);
            assert_eq!(output.truncation.unwrap().kind, oraclemcp_db::OutputLimitKind::LineLimit);
            Ok(())
        }.await;
        conn.close(&cx).await.unwrap();
        outcome.unwrap();
    }));
}
