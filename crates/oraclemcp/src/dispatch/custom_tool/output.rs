//! Typed package output, bounded independently of the routine's effects proof.

use super::*;
use oraclemcp_core::{CustomToolDef, PackageOracleType};
#[cfg(test)]
use oraclemcp_db::OracleCell;
use oraclemcp_db::{BoundedDbmsOutput, OutputLimitKind, OutputTruncation};

pub(super) fn has_output(def: &CustomToolDef) -> bool {
    def.implicit_results
        || def.output.scalar
        || def.output.dbms_output.enabled
        || def
            .args
            .iter()
            .any(|arg| arg.direction != PackageArgDirection::In)
}

pub(super) fn guard_masked_output(def: &CustomToolDef, masked: bool) -> Result<(), ErrorEnvelope> {
    if masked && has_output(def) {
        return Err(ErrorEnvelope::new(
            ErrorClass::PolicyDenied,
            "CUSTOM_TOOL_MASKED_OUTPUT: package output cannot be proven masked",
        )
        .with_statement_outcome(StatementOutcome::NotStarted));
    }
    Ok(())
}

pub(super) fn guard_backend_output(
    def: &CustomToolDef,
    backend: OracleBackend,
) -> Result<(), ErrorEnvelope> {
    match backend {
        OracleBackend::RustOracle => Ok(()),
        OracleBackend::OfficialOracle
            if def.args.iter().all(|arg| {
                arg.direction == PackageArgDirection::In
                    || matches!(
                        arg.oracle_type,
                        PackageOracleType::Number | PackageOracleType::Varchar2
                    )
            }) =>
        {
            Ok(())
        }
        _ => Err(package_unavailable(
            "CUSTOM_TOOL_OUTPUT_UNAVAILABLE: a signed output type is unavailable on the selected Oracle backend",
        )),
    }
}

fn record_cap(caps: &mut Vec<Value>, channel: &str, cap: OutputTruncation) {
    let mut value = serde_json::to_value(cap).expect("typed output cap serializes");
    value["channel"] = json!(channel);
    caps.push(value);
}

pub(super) fn package_result(
    plan: &PackageCallPlan,
    result: &oraclemcp_db::ExecuteOutcome,
) -> Result<Value, ErrorEnvelope> {
    let slots: Vec<_> = plan
        .wrapper
        .bindings
        .iter()
        .filter(|slot| slot.direction != PackageArgDirection::In)
        .collect();
    if slots.len() != result.out_binds().len() {
        return Err(package_unavailable(
            "native package output does not match the signed slots",
        ));
    }
    let mut row = serde_json::Map::new();
    let mut caps = Vec::new();
    // PL/SQL scalars fit within these wire buffers. Their smaller signed byte
    // bounds are applied below without the query serializer's 4000-char cap.
    let opts = SerializeOptions {
        max_text_chars: Some(32_767),
        max_blob_bytes: 32_767,
        numbers_as_float: false,
        ..Default::default()
    };
    for (slot, cell) in slots.into_iter().zip(result.out_binds()) {
        if matches!(
            slot.oracle_type,
            PackageOracleType::Varchar2 | PackageOracleType::Nvarchar2
        ) && cell.bytes.is_some()
        {
            return Err(package_unavailable(format!(
                "CUSTOM_TOOL_OUTPUT_UNAVAILABLE: undecodable text in {} output",
                cell.oracle_type
            )));
        }
        let mut cell = cell.clone();
        if slot.oracle_type == PackageOracleType::Boolean
            && cell.oracle_type.eq_ignore_ascii_case("PL/SQL BOOLEAN")
        {
            // The pinned PL/SQL slot has the same boolean payload contract as
            // the SQL BOOLEAN serializer; arbitrary text types stay refused.
            cell.oracle_type = "BOOLEAN".into();
        }
        if slot.oracle_type == PackageOracleType::RefCursor {
            let value = oraclemcp_db::serialize_cell(&cell, &SerializeOptions::default());
            if !value.is_null() {
                let rows = value
                    .get("rows")
                    .and_then(Value::as_array)
                    .ok_or_else(|| package_unavailable("cursor output has no typed rows"))?;
                let limits = &plan.signed.definition().output;
                let bytes = rows
                    .iter()
                    .try_fold(0usize, |sum, row| {
                        serde_json::to_vec(row)
                            .ok()
                            .and_then(|v| sum.checked_add(v.len()))
                    })
                    .ok_or_else(|| package_unavailable("cursor output byte accounting failed"))?;
                if rows.len() > limits.max_rows || bytes > limits.max_bytes {
                    return Err(package_unavailable(
                        "cursor adapter exceeded the signed row or byte cap",
                    ));
                }
            }
            if value.get("truncated").and_then(Value::as_bool) == Some(true) {
                let cap: OutputTruncation = serde_json::from_value(
                    value
                        .get("truncation")
                        .cloned()
                        .ok_or_else(|| package_unavailable("cursor cap evidence is missing"))?,
                )
                .map_err(|_| package_unavailable("cursor cap evidence is unreadable"))?;
                record_cap(&mut caps, &slot.bind_name, cap);
            }
            row.insert(slot.bind_name.clone(), value);
            continue;
        }
        let length = cell.bytes.as_ref().map_or_else(
            || {
                cell.value.as_ref().map_or(0, |v| {
                    if slot.oracle_type == PackageOracleType::Raw {
                        v.len() / 2
                    } else {
                        v.len()
                    }
                })
            },
            Vec::len,
        );
        let wire_length = cell.bytes.as_ref().map_or_else(
            || {
                cell.value.as_ref().map_or(0, |v| {
                    if slot.oracle_type == PackageOracleType::Raw {
                        v.len() / 2
                    } else {
                        v.chars().count()
                    }
                })
            },
            Vec::len,
        );
        let wire_short = cell
            .source_length
            .is_some_and(|source| source > wire_length);
        if slot.oracle_type == PackageOracleType::Raw
            && cell.bytes.is_none()
            && cell.value.as_ref().is_some_and(|text| {
                text.len() % 2 != 0 || !text.bytes().all(|b| b.is_ascii_hexdigit())
            })
        {
            return Err(package_unavailable(
                "native RAW output is not hexadecimal or binary",
            ));
        }
        let limit = slot.max_bytes as usize;
        if length > limit {
            record_cap(
                &mut caps,
                &slot.bind_name,
                OutputTruncation {
                    kind: OutputLimitKind::ScalarByteLimit,
                    limit,
                    observed: Some(length),
                },
            );
            if cell.bytes.is_some() {
                // The binary serializer applies this byte cap and records the
                // full original byte length in its typed RAW object below.
            } else if matches!(
                slot.oracle_type,
                PackageOracleType::Varchar2 | PackageOracleType::Nvarchar2
            ) {
                if let Some(text) = &mut cell.value {
                    let mut end = limit;
                    while !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    text.truncate(end);
                }
            } else if slot.oracle_type == PackageOracleType::Raw {
                if let Some(text) = &mut cell.value {
                    text.truncate(limit * 2);
                }
            } else {
                // A prefix of NUMBER, DATE, BOOLEAN or a floating value would
                // fabricate a different typed value. Mark it unavailable.
                cell.value = None;
            }
        }
        if wire_short {
            record_cap(
                &mut caps,
                &slot.bind_name,
                OutputTruncation {
                    kind: OutputLimitKind::WireValueLimit,
                    limit: wire_length,
                    observed: cell.source_length,
                },
            );
            if !matches!(
                slot.oracle_type,
                PackageOracleType::Varchar2 | PackageOracleType::Nvarchar2 | PackageOracleType::Raw
            ) {
                cell.value = None;
            }
        }
        // Source length was converted to typed cap evidence; do not let the
        // generic scalar serializer change this declared value's JSON type.
        cell.source_length = None;
        let scalar_opts = SerializeOptions {
            max_blob_bytes: limit,
            ..opts.clone()
        };
        let mut value = oraclemcp_db::serialize_cell(&cell, &scalar_opts);
        if wire_short && cell.bytes.is_some() {
            value["truncated"] = json!(true);
        }
        if slot.oracle_type == PackageOracleType::Boolean && !value.is_null() && !value.is_boolean()
        {
            return Err(package_unavailable(
                "native BOOLEAN output has an unreadable representation",
            ));
        }
        row.insert(slot.bind_name.clone(), value);
    }
    let def = plan.signed.definition();
    let mut value = if def.output.scalar {
        if row.len() != 1 {
            return Err(package_unavailable(
                "scalar output requires exactly one signed output slot",
            ));
        }
        json!({"value": row.into_values().next().expect("one scalar")})
    } else {
        let rows = if row.is_empty() {
            Vec::new()
        } else {
            vec![Value::Object(row)]
        };
        json!({"rows":rows})
    };
    value["truncated"] = json!(!caps.is_empty());
    value["truncations"] = json!(caps);
    Ok(value)
}

pub(super) struct CaptureState {
    pub(super) enabled: bool,
    observation: Option<Value>,
}

fn optional_unavailable(error: &DbError) -> bool {
    if error.is_uncertain_session_state() {
        return false;
    }
    match error {
        DbError::UnsupportedFeature(_) => true,
        DbError::Query(message)
        | DbError::Execute(message)
        | DbError::ServerQuery(message)
        | DbError::ServerExecute(message) => {
            message == "DBMS_OUTPUT capture is not supported by this Oracle backend"
                || matches!(
                    oraclemcp_error::parse_ora_code(message),
                    Some(904 | 942 | 1031 | 4043 | 6550)
                )
        }
        _ => false,
    }
}

fn unavailable_observation() -> Value {
    json!({"channel":"DBMS_OUTPUT", "status":"unavailable",
        "reason":"optional_capture_capability_unavailable"})
}

pub(super) fn server_buffer_bytes(def: &CustomToolDef) -> u32 {
    // Oracle's bounded buffer has a 2000-byte minimum. The smaller signed
    // capture cap still applies to the returned lines after draining.
    def.output.dbms_output.max_bytes.clamp(2_000, 1_000_000)
}

pub(super) fn annotate_output_error(
    mut error: ErrorEnvelope,
    def: &CustomToolDef,
    capture_enabled: bool,
) -> ErrorEnvelope {
    // The signed budget alone does not prove ENABLE succeeded: unavailable
    // optional capture may proceed with an observation. Never invent its cap.
    if capture_enabled && def.output.dbms_output.enabled && error.ora_code == Some(20_000) {
        let cap = if error.message.contains("ORU-10027:") {
            Some((
                OutputLimitKind::ServerBufferLimit,
                server_buffer_bytes(def) as usize,
            ))
        } else if error.message.contains("ORU-10028:") {
            Some((OutputLimitKind::ServerLineLimit, 32_767))
        } else {
            None
        };
        if let Some((kind, limit)) = cap {
            error.output_truncation = Some(OutputTruncation {
                kind,
                limit,
                observed: None,
            });
        }
    }
    error
}

pub(super) async fn enable_output(
    cx: &Cx,
    conn: &dyn OracleConnection,
    def: &CustomToolDef,
) -> Result<CaptureState, DbError> {
    if !def.output.dbms_output.enabled {
        return Ok(CaptureState {
            enabled: false,
            observation: None,
        });
    }
    match conn
        .enable_dbms_output(cx, Some(server_buffer_bytes(def)))
        .await
    {
        Ok(()) => Ok(CaptureState {
            enabled: true,
            observation: None,
        }),
        Err(error) if optional_unavailable(&error) => Ok(CaptureState {
            enabled: false,
            observation: Some(unavailable_observation()),
        }),
        Err(error) => Err(error),
    }
}

pub(super) async fn read_output(
    cx: &Cx,
    conn: &dyn OracleConnection,
    def: &CustomToolDef,
    capture: CaptureState,
) -> Result<(Option<BoundedDbmsOutput>, Option<Value>), DbError> {
    if !capture.enabled {
        return Ok((None, capture.observation));
    }
    let limits = &def.output.dbms_output;
    match conn
        .read_bounded_dbms_output(cx, limits.max_lines as usize, limits.max_bytes as usize)
        .await
    {
        Ok(output) => Ok((Some(output), None)),
        Err(error) if optional_unavailable(&error) => Ok((None, Some(unavailable_observation()))),
        Err(error) => Err(error),
    }
}

pub(super) fn attach_output(
    value: &mut Value,
    output: Option<BoundedDbmsOutput>,
    observation: Option<Value>,
) {
    if let Some(output) = output {
        if let Some(cap) = output.truncation {
            value["truncated"] = json!(true);
            let caps = value["truncations"]
                .as_array_mut()
                .expect("package result has cap array");
            record_cap(caps, "DBMS_OUTPUT", cap);
        }
        value["dbms_output"] = json!(output);
    }
    if let Some(observation) = observation {
        value["output_observations"] = json!([observation]);
    }
}

#[cfg(test)]
#[path = "../tests/custom_tool/output.rs"]
mod tests;
