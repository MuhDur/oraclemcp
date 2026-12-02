#![no_main]

use libfuzzer_sys::fuzz_target;
use oraclemcp_core::{CustomToolDef, PackageArgDirection, bind_params, package_call_wrapper};
use oraclemcp_db::{OracleBind, OracleCell, OracleRow};
use serde_json::json;

fn argument(position: usize, name: Option<&str>, ty: &str, direction: &str) -> OracleRow {
    let pos = position.to_string();
    OracleRow {
        columns: [
            ("SUBPROGRAM_ID", Some("1")),
            ("OVERLOAD", None),
            ("POSITION", Some(&pos)),
            ("DATA_LEVEL", Some("0")),
            ("ARGUMENT_NAME", name),
            ("DATA_TYPE", Some(ty)),
            ("IN_OUT", Some(direction)),
        ]
        .into_iter()
        .map(|(key, value)| {
            (
                key.to_owned(),
                OracleCell::new("VARCHAR2", value.map(str::to_owned)),
            )
        })
        .collect(),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&shape, data)) = data.split_first() else {
        return;
    };
    let returns = shape & 1 != 0;
    let cursor = returns && shape & 128 != 0;
    let in_out = shape & 2 != 0;
    let (identifier, payload) = data.split_at(data.len().min(usize::from(shape >> 5)));
    let suffix = identifier
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<String>();
    let owner = format!("Owner_{suffix}");
    let pkg = format!("Pkg${suffix}");
    let member = format!("Fn#{suffix}");
    let name = format!("Arg_{suffix}");
    let bind = format!("p_{suffix}");
    let text = String::from_utf8_lossy(payload).into_owned();
    let byte = payload.first().copied().unwrap_or(0);
    let (ty, declaration, expression) = match (shape >> 3) % 9 {
        0 => ("VARCHAR2", "VARCHAR2(32767)", format!(":{bind}")),
        1 => ("NVARCHAR2", "NVARCHAR2(16383)", format!(":{bind}")),
        2 => (
            "RAW",
            "RAW(32767)",
            format!("SYS.STANDARD.HEXTORAW(:{bind})"),
        ),
        3 => (
            "DATE",
            "DATE",
            format!(
                "SYS.STANDARD.TO_DATE(:{bind}, 'FXYYYY-MM-DD\"T\"HH24:MI:SS', 'NLS_DATE_LANGUAGE=American')"
            ),
        ),
        4 => (
            "TIMESTAMP",
            "TIMESTAMP(9)",
            format!(
                "SYS.STANDARD.TO_TIMESTAMP(:{bind}, 'FXYYYY-MM-DD\"T\"HH24:MI:SS.FF9', 'NLS_DATE_LANGUAGE=American')"
            ),
        ),
        5 => ("NUMBER", "NUMBER", format!(":{bind}")),
        6 => ("BINARY_FLOAT", "BINARY_FLOAT", format!(":{bind}")),
        7 => ("BINARY_DOUBLE", "BINARY_DOUBLE", format!(":{bind}")),
        _ => ("BOOLEAN", "BOOLEAN", format!(":{bind}")),
    };
    let (param_type, value, expected_bind) = match ty {
        "NUMBER" => ("integer", json!(byte), OracleBind::I64(i64::from(byte))),
        "BINARY_FLOAT" | "BINARY_DOUBLE" => {
            let number = f64::from(byte) / 4.0;
            ("number", json!(number), OracleBind::F64(number))
        }
        "BOOLEAN" => ("boolean", json!(byte != 0), OracleBind::Bool(byte != 0)),
        _ => ("string", json!(text), OracleBind::String(text)),
    };
    let mut args = Vec::new();
    let mut rows = Vec::new();
    let mut directions = Vec::new();
    if returns {
        let ty = if cursor { "REF_CURSOR" } else { "NUMBER" };
        args.push(json!({"oracle_type":ty,"direction":"RETURN","bind_name":"result"}));
        rows.push(argument(
            0,
            None,
            if cursor { "REF CURSOR" } else { "NUMBER" },
            "OUT",
        ));
    }
    args.push(json!({"oracle_name":name, "oracle_type":ty,"direction":if in_out {"IN_OUT"} else {"IN"},"bind_name":bind}));
    rows.push(argument(
        1,
        Some(&name),
        if ty == "BOOLEAN" {
            "PL/SQL BOOLEAN"
        } else {
            ty
        },
        if in_out { "IN/OUT" } else { "IN" },
    ));
    if shape & 4 != 0 {
        rows.reverse();
    }
    let def: CustomToolDef = serde_json::from_value(json!({
        "name":"workshop_echo","description":"Echo one synthetic value",
        "closure_sha256":"a".repeat(64),
        "routine":{"owner":owner,"package":pkg,"member":member,"subprogram_id":1},
        "args":args,"params":[{"name":bind,"type":param_type,"required":true}]
    }))
    .unwrap();
    let wrapper =
        package_call_wrapper(&def, &rows).expect("complete matching dictionary projection");
    let values = bind_params(&def, &json!({(bind.clone()): value})).unwrap();
    assert_eq!(values, vec![(bind.clone(), expected_bind)]);

    let index = usize::from(returns);
    let ret_decl = match (returns, cursor) {
        (_, true) => "  omcp_p0 SYS_REFCURSOR;\n",
        (true, _) => "  omcp_p0 NUMBER;\n",
        _ => "",
    };
    let call = if returns { "omcp_p0 := " } else { "" };
    let ret_out = if returns {
        "  :result := omcp_p0;\n"
    } else {
        ""
    };
    let io_out = if in_out {
        format!("  :omcp_io{index} := omcp_p{index};\n")
    } else {
        String::new()
    };
    let expected = format!(
        "DECLARE\n{ret_decl}  omcp_p{index} {declaration};\nBEGIN\n  omcp_p{index} := {expression};\n  {call}\"{owner}\".\"{pkg}\".\"{member}\"(\"{name}\" => omcp_p{index});\n{ret_out}{io_out}END;"
    );
    assert_eq!(wrapper.sql, expected);
    directions.push((bind.as_str(), PackageArgDirection::In));
    if returns {
        directions.push(("result", PackageArgDirection::Return));
    }
    if in_out {
        directions.push((bind.as_str(), PackageArgDirection::Out));
    }
    assert_eq!(
        wrapper
            .bindings
            .iter()
            .map(|b| (b.bind_name.as_str(), b.direction))
            .collect::<Vec<_>>(),
        directions
    );
});
