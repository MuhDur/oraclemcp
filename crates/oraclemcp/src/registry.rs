//! The advertised tool surface for the `oraclemcp` server.
//!
//! Pure data — no database access. [`tool_registry`] builds the
//! governed, least-privilege config-inspection, read, and guarded execute tools the server dispatches (see
//! [`crate::dispatch`]); [`capabilities`] assembles the zero-arg
//! `oracle_capabilities` report from that surface plus the build's feature
//! tiers. The `oracle_capabilities` discovery tool itself is answered by
//! `oraclemcp-core` directly (it is added to the wire `tools/list` by the
//! server, never dispatched), so it is NOT registered here.

use oraclemcp_core::capabilities::{CapabilitiesReport, FeatureTiers};
use oraclemcp_core::tools::{ApprovalAction, ToolDescriptor, ToolRegistry, ToolTier};
use oraclemcp_guard::OperatingLevel;
use serde_json::{Value, json};
use std::sync::OnceLock;

/// Internal action policy from the same descriptors used by tools/list.
/// The cache contains no independent tool-name policy table.
pub(crate) fn approval_action(name: &str) -> Option<ApprovalAction> {
    static ACTIONS: OnceLock<std::collections::BTreeMap<String, ApprovalAction>> = OnceLock::new();
    ACTIONS
        .get_or_init(|| {
            tool_registry()
                .tools
                .into_iter()
                .filter_map(|tool| tool.approval_action.map(|action| (tool.name, action)))
                .collect()
        })
        .get(name)
        .copied()
}

/// The tool names this server dispatches, in registration order.
/// Kept as a constant so the dispatcher and the unit tests pin the exact set.
pub const TOOL_NAMES: [&str; 61] = [
    "oracle_list_profiles",
    "oracle_connection_info",
    "oracle_switch_profile",
    "oracle_set_session_level",
    "oracle_request_grant",
    "oracle_query",
    "oracle_semantic_search",
    "oracle_diff",
    "oracle_preview_sql",
    "oracle_execute",
    "oracle_checkpoint",
    "oracle_undo_to",
    "oracle_preview_dml",
    "oracle_compile_object",
    "oracle_create_or_replace",
    "oracle_patch_source",
    "oracle_change_request",
    "oracle_list_schemas",
    "oracle_schema_inspect",
    "oracle_search_objects",
    "oracle_orient",
    "oracle_describe",
    "oracle_describe_index",
    "oracle_describe_trigger",
    "oracle_describe_view",
    "oracle_get_ddl",
    "oracle_get_source",
    "oracle_sample_rows",
    "oracle_read_clob",
    "oracle_compile_errors",
    "oracle_search_source",
    "oracle_plscope_inspect",
    "oracle_explain_plan",
    "oracle_top_queries",
    "oracle_plan_timeline",
    "oracle_db_health",
    // Compatibility aliases for agents migrating from shorter Oracle MCP tool
    // names. These route to the prefixed tools in dispatch and share the same
    // guardrails.
    "current_database",
    "switch_database",
    "enable_writes",
    "disable_writes",
    "query",
    "preview_sql",
    "execute_approved",
    "compile_object",
    "compile_with_warnings",
    "create_or_replace",
    "patch_package",
    "patch_view",
    "read_patch_preview",
    "deploy_ddl",
    "list_objects",
    "list_schemas",
    "get_schema",
    "describe_table",
    "describe_index",
    "describe_trigger",
    "describe_view",
    "get_ddl",
    "get_object_source",
    "get_errors",
    "get_clob",
];

/// The governed canonical surface is the `oracle_*` tools; every other
/// registered name in [`TOOL_NAMES`] is a compatibility alias. Naming the
/// prefix once lets the generated tool docs and the dispatch routing agree by
/// construction instead of by a second hand-kept list.
pub const CANONICAL_TOOL_PREFIX: &str = "oracle_";

/// The canonical tool a compatibility alias routes to, for the generated alias
/// table (`oraclemcp robot-docs tools --markdown`). Returns `None` for a
/// canonical `oracle_*` tool.
///
/// Plain renames mirror [`crate::dispatch::tool_routing::canonical_tool_name`]
/// (kept honest by `alias_targets_match_dispatch_routing`). Three names —
/// `execute_approved`, `deploy_ddl`, and `read_patch_preview` — are
/// compatibility wrappers that extend a guarded path rather than rename it, so
/// their targets are declared here explicitly.
#[must_use]
pub fn alias_target(name: &str) -> Option<&'static str> {
    let target = match name {
        "current_database" => "oracle_connection_info",
        "switch_database" => "oracle_switch_profile",
        "enable_writes" | "disable_writes" => "oracle_set_session_level",
        "query" => "oracle_query",
        "preview_sql" => "oracle_preview_sql",
        "execute_approved" => "oracle_execute",
        "compile_object" | "compile_with_warnings" => "oracle_compile_object",
        "create_or_replace" => "oracle_create_or_replace",
        "patch_package" | "patch_view" => "oracle_patch_source",
        "read_patch_preview" => "oracle_patch_source",
        "deploy_ddl" => "oracle_create_or_replace",
        "list_objects" | "get_schema" => "oracle_schema_inspect",
        "list_schemas" => "oracle_list_schemas",
        "describe_table" => "oracle_describe",
        "describe_index" => "oracle_describe_index",
        "describe_trigger" => "oracle_describe_trigger",
        "describe_view" => "oracle_describe_view",
        "get_ddl" => "oracle_get_ddl",
        "get_object_source" => "oracle_get_source",
        "get_errors" => "oracle_compile_errors",
        "get_clob" => "oracle_read_clob",
        _ => return None,
    };
    Some(target)
}

#[must_use]
pub fn tool_names() -> Vec<&'static str> {
    #[cfg(feature = "plsql-intelligence")]
    {
        let mut names = TOOL_NAMES.to_vec();
        names.extend_from_slice(&crate::plsql_tools::TOOL_NAMES);
        names
    }
    #[cfg(not(feature = "plsql-intelligence"))]
    {
        TOOL_NAMES.to_vec()
    }
}

/// Return every undeclared top-level argument and the declared property names.
/// The same registry drives `tools/list`, so runtime admission cannot silently
/// accept a property that the tool schema says is forbidden.
pub(crate) fn undeclared_arguments(
    tool_name: &str,
    args: &Value,
) -> Option<(Vec<String>, Vec<String>)> {
    let Value::Object(arguments) = args else {
        return None;
    };
    static PROPERTIES: OnceLock<Vec<(String, Vec<String>)>> = OnceLock::new();
    let properties = PROPERTIES.get_or_init(|| {
        tool_registry()
            .tools
            .into_iter()
            .map(|tool| {
                let names = tool
                    .input_schema
                    .as_ref()
                    .and_then(|schema| schema.get("properties"))
                    .and_then(Value::as_object)
                    .map(|properties| properties.keys().cloned().collect())
                    .unwrap_or_default();
                (tool.name, names)
            })
            .collect()
    });
    let (_, accepted) = properties.iter().find(|(name, _)| name == tool_name)?;
    let unknown = arguments
        .keys()
        .filter(|name| !accepted.contains(name))
        .cloned()
        .collect::<Vec<_>>();
    (!unknown.is_empty()).then(|| (unknown, accepted.clone()))
}

/// A JSON-Schema `object` with the given required string properties (plus any
/// extra property fragments), `additionalProperties: false`.
fn object_schema(props: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": false,
    })
}

/// Canonicalize the historical schema fragments through the runtime alias
/// declarations. Deprecated inputs remain discoverable as annotations, never
/// as canonical schema properties or requirements.
fn canonicalize_argument_schema(tool: &str, schema: &mut Value) {
    let aliases = crate::dispatch::args::aliases_for(tool).collect::<Vec<_>>();
    if aliases.is_empty() {
        return;
    }
    let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) else {
        return;
    };
    for alias in &aliases {
        if let Some(property) = properties.remove(alias.alias) {
            let canonical = properties
                .entry(alias.canonical.to_owned())
                .or_insert_with(|| property.clone());
            if canonical
                .get("description")
                .and_then(Value::as_str)
                .is_some_and(|description| description.to_ascii_lowercase().contains("alias for "))
                && !property
                    .get("description")
                    .and_then(Value::as_str)
                    .is_some_and(|description| {
                        description.to_ascii_lowercase().contains("alias for ")
                    })
            {
                *canonical = property;
            }
        }
    }
    if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
        let mut names = std::collections::BTreeSet::new();
        for field in std::mem::take(required) {
            let Some(name) = field.as_str() else { continue };
            let canonical = aliases
                .iter()
                .find(|alias| alias.alias == name)
                .map_or(name, |alias| alias.canonical);
            if names.insert(canonical.to_owned()) {
                required.push(json!(canonical));
            }
        }
    }
    schema["x-deprecated-aliases"] = json!(
        aliases
            .iter()
            .filter(|alias| schema["properties"].get(alias.canonical).is_some())
            .map(|alias| alias.deprecation())
            .collect::<Vec<_>>()
    );
}

/// Merge property fragments into a base `properties` object. Keys serialize
/// sorted (serde_json is built without preserve_order here), so merge order is
/// wire-irrelevant; this only de-duplicates the recurring fragment literals.
fn props_with(base: Value, fragments: &[Value]) -> Value {
    let mut base = base;
    if let Value::Object(map) = &mut base {
        for fragment in fragments {
            if let Value::Object(extra) = fragment {
                for (k, v) in extra {
                    map.insert(k.clone(), v.clone());
                }
            }
        }
    }
    base
}

/// The standard per-call `timeout_seconds` override property, repeated across
/// every live-DB tool schema.
fn timeout_seconds_prop() -> Value {
    json!({
        "timeout_seconds": { "type": "integer", "minimum": 1, "maximum": 3600, "description": "Tightens the profile's total request deadline and each Oracle round-trip cap for this tool call. It cannot widen the profile ceiling." }
    })
}

/// The `confirm` token property plus its two fixed aliases. Only the `confirm`
/// description varies per tool; `token`/`confirmation_token` are always aliases.
fn confirm_trio(confirm_description: &str) -> Value {
    json!({
        "confirm": { "type": "string", "description": confirm_description },
        "token": { "type": "string", "description": "Alias for confirm." },
        "confirmation_token": { "type": "string", "description": "Alias for confirm." }
    })
}

/// The seven status-bearing impact fields are present on a preview even when
/// their computation is not wired yet. A conditional schema keeps apply
/// results valid while requiring impact whenever a preview result says so.
fn confirmation_preview_output_schema(always_preview: bool) -> Value {
    let field = json!({
        "type": "object",
        "properties": {
            "status": { "type": "string", "enum": ["computed", "estimated", "unavailable", "not_applicable"] },
            "reason": { "type": "string" },
            "value": {}
        },
        "required": ["status"],
        "additionalProperties": false
    });
    let mut schema = json!({
        "type": "object",
        "properties": {
            "preview": { "type": "boolean" },
            "confirmation": { "type": ["object", "null"], "additionalProperties": true },
            "execute_confirmation": { "type": ["object", "null"], "additionalProperties": true },
            "impact": {
                "type": "object",
                "properties": {
                    "binding": {
                        "type": "object",
                        "properties": {
                            "version": { "const": 1 },
                            "decisive": { "type": "object" },
                            "observations": { "type": "object" }
                        },
                        "required": ["version", "decisive", "observations"]
                    },
                    "rows": field,
                    "dependents": field,
                    "effects": field,
                    "sast": field,
                    "cost": field,
                    "locks": field,
                    "reversibility": field
                },
                "required": ["binding", "rows", "dependents", "effects", "sast", "cost", "locks", "reversibility"]
            }
        },
        "additionalProperties": true
    });
    if always_preview {
        schema["required"] = json!(["impact", "execute_confirmation"]);
    } else {
        schema["if"] = json!({"properties": {"preview": {"const": true}}, "required": ["preview"]});
        schema["then"] = json!({"required": ["impact", "confirmation"]});
    }
    schema
}

fn advertises_confirmation_preview(tool: &ToolDescriptor) -> bool {
    if matches!(tool.name.as_str(), "oracle_preview_sql" | "preview_sql") {
        return true;
    }
    let properties = tool
        .input_schema
        .as_ref()
        .and_then(|schema| schema.get("properties"))
        .and_then(Value::as_object);
    properties.is_some_and(|p| p.contains_key("execute") && p.contains_key("confirm"))
}

/// The DBMS_OUTPUT capture cluster shared by oracle_execute and execute_approved.
/// Only the `capture_dbms_output` description differs between the two tools.
fn dbms_output_props(capture_description: &str) -> Value {
    json!({
        "capture_dbms_output": { "type": "boolean", "description": capture_description },
        "dbms_output": { "type": "boolean", "description": "Alias for capture_dbms_output." },
        "dbms_output_max_lines": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum DBMS_OUTPUT lines to return when capture_dbms_output=true (default 200)." },
        "max_dbms_output_lines": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for dbms_output_max_lines." },
        "dbms_output_max_chars": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Maximum DBMS_OUTPUT characters to return when capture_dbms_output=true (default 200000)." },
        "max_dbms_output_chars": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Alias for dbms_output_max_chars." }
    })
}

fn preview_sql_properties() -> Value {
    props_with(
        json!({
            "sql": { "type": "string", "description": "SQL statement to classify. It is never executed by this preview." },
            "binds": { "type": "array", "items": {}, "description": "Positional bind values to bind into the confirmation without exposing them in the preview result." },
            "commit": { "type": "boolean", "description": "The exact commit mode intended for oracle_execute. Default false; a later commit=true requires a new preview." },
            "hold": { "type": "boolean", "description": "The exact reversible-workspace hold mode intended for oracle_execute. Default false." },
            "scoped_grant": { "type": "string", "description": "Explicit scoped-grant reference intended for execution; its identity is bound into this preview." }
        }),
        &[
            dbms_output_props(
                "Exact DBMS_OUTPUT capture mode intended for oracle_execute; default false.",
            ),
            timeout_seconds_prop(),
        ],
    )
}

/// Canonical JSON cell value emitted by the row serializer. Oracle NUMBER is a
/// string by default for lossless precision; JSON numbers appear only for
/// binary float/double or explicit `numbers_as_float=true`.
fn row_cell_schema() -> Value {
    json!({
        "description": "Serialized Oracle cell value. Oracle NUMBER values are strings by default for lossless precision; JSON numbers are used only for binary float/double or numbers_as_float=true.",
        "oneOf": [
            { "type": "string" },
            { "type": "number" },
            { "type": "boolean" },
            { "type": "null" },
            { "type": "object", "additionalProperties": true },
            { "type": "array", "items": {} }
        ]
    })
}

fn row_object_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": row_cell_schema()
    })
}

fn request_grant_input_schema() -> Value {
    let shape = [
        "target",
        "verbs",
        "predicate",
        "max_rows_per_statement",
        "max_statements",
        "max_total_rows",
        "ttl_seconds",
    ];
    let mut schema = object_schema(
        json!({
            "action":{"type":"string","enum":["preview","apply","status","drop"]},
            "target":object_schema(json!({"owner":{"type":"string"},"table":{"type":"string"}}), &["owner","table"]),
            "verbs":{"type":"array","minItems":1,"items":{"type":"string"}},
            "columns":{"type":"array","items":{"type":"string"}},
            "predicate":{"type":"array","minItems":1,"description":"An AND of typed comparisons on exact catalog column names. Use decimal strings for fractional or high-precision Oracle NUMBER values.","items":object_schema(json!({
                "column":{"type":"string"},"op":{"enum":["eq","ne","lt","le","gt","ge","in","between","is_null","is_not_null"]},
                "value":{},"values":{"type":"array","items":{}},"low":{},"high":{}
            }), &["column","op"])},
            "max_rows_per_statement":{"type":"integer","minimum":1},
            "max_statements":{"type":"integer","minimum":1},"max_total_rows":{"type":"integer","minimum":1},
            "ttl_seconds":{"type":"integer","minimum":1,"maximum":3600},
            "commit_allowed":{"type":"boolean"},"confirm":{"type":"string"},"grant":{"type":"string"}
        }),
        &["action"],
    );
    // Keep an object at the root for MCP function adapters. The required action
    // selects the permitted arguments for each operation.
    schema["dependentSchemas"] = json!({"action":{"oneOf":[
        {"properties":{"action":{"const":"preview"},"grant":false,"confirm":false},"required":shape},
        {"properties":{"action":{"const":"apply"},"grant":false},"required":["confirm"],
         "anyOf":[{"maxProperties":2},{"required":shape}]},
        {"properties":{"action":{"const":"status"}},"maxProperties":1},
        {"properties":{"action":{"const":"drop"}},"required":["grant"],"maxProperties":2}
    ]}});
    schema
}

fn query_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "columns": {
                "type": "array",
                "description": "Column names in select-list order.",
                "items": { "type": "string" }
            },
            "rows": {
                "type": "array",
                "description": "Serialized rows keyed by column name. NUMBER cells are strings unless numbers_as_float=true.",
                "items": row_object_schema()
            },
            "format": {
                "type": "string",
                "enum": ["arrow"],
                "description": "Present as arrow when oracle_query was requested with format=arrow. In that form rows is omitted and the governed page is carried in arrow_ipc_b64."
            },
            "arrow_ipc_b64": {
                "type": "string",
                "contentEncoding": "base64",
                "description": "Base64 Apache Arrow IPC stream for the already-masked, audit-bound result page. Each UTF-8 cell is a JSON literal; see arrow_cell_encoding."
            },
            "arrow_cell_encoding": {
                "type": "string",
                "enum": ["json_utf8_literal_v1"],
                "description": "Arrow cell encoding used by arrow_ipc_b64. Decode each UTF-8 value as a JSON literal to recover the same value as JSON mode."
            },
            "row_count": { "type": "integer", "minimum": 0 },
            "truncated": { "type": "boolean" },
            "next_cursor": { "type": ["string", "null"] },
            "total_bytes": { "type": "integer", "minimum": 0 },
            "mask_certificate": {
                "type": "object",
                "description": "Present when result masking transformed the page: proof-carrying per-column mask decisions plus the audit entry hash binding those decisions into the audit chain.",
                "additionalProperties": true
            },
            "inlined": { "type": "boolean", "description": "False when the result was materialized as an export resource (export=true) rather than inlined." },
            "export": {
                "type": "object",
                "description": "Present when export=true: metadata for the materialized oracle-export://{id} resource, readable only by the originating principal under the exact scope grant.",
                "additionalProperties": true
            },
            "resource_link": {
                "type": "object",
                "description": "Present when export=true: an MCP resource_link to the export, to fetch via resources/read.",
                "additionalProperties": true
            },
            "next_step": { "type": "string" }
        },
        "required": ["columns", "row_count"],
        "additionalProperties": true
    })
}

fn effective_access_output_schema() -> Value {
    json!({
        "type": "object",
        "description": "Effective MCP session access, derived from the active profile policy and current operating-level window. It is independent of Oracle database open mode.",
        "properties": {
            "operating_level": { "type": "string", "enum": ["READ_ONLY", "READ_WRITE", "DDL", "ADMIN"] },
            "max_level": { "type": "string", "enum": ["READ_ONLY", "READ_WRITE", "DDL", "ADMIN"], "description": "Profile's configured maximum operating level before any narrower request scope." },
            "protected": { "type": "boolean" },
            "writes_permitted_now": { "type": "boolean", "description": "True only while the effective operating level is above READ_ONLY, including a live temporary elevation window." }
        },
        "required": ["operating_level", "max_level", "protected", "writes_permitted_now"],
        "additionalProperties": false
    })
}

fn connection_info_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "active_profile": { "type": ["string", "null"] },
            "connected": { "type": "boolean" },
            "effective_access": effective_access_output_schema(),
            "connection": {
                "type": ["object", "null"],
                "description": "Oracle connection metadata. Its legacy open_mode/read_only fields, and database_state group, describe Oracle database state rather than permissions granted by this MCP profile.",
                "properties": {
                    "open_mode": { "type": ["string", "null"], "description": "Oracle database open mode, not the MCP session operating level." },
                    "read_only": { "type": "boolean", "description": "Whether the Oracle database role/open mode is read-only, not whether this MCP profile permits writes." },
                    "database_state": {
                        "type": "object",
                        "properties": {
                            "database_role": { "type": ["string", "null"] },
                            "open_mode": { "type": ["string", "null"] },
                            "read_only": { "type": "boolean" },
                            "read_only_reason": { "type": ["string", "null"] }
                        },
                        "required": ["read_only"],
                        "additionalProperties": false
                    }
                },
                "additionalProperties": true
            },
            "connection_error": { "type": "object", "additionalProperties": true }
        },
        "required": ["connected", "effective_access"],
        "additionalProperties": true
    })
}

fn semantic_search_output_schema() -> Value {
    let mut schema = query_output_schema();
    let properties = schema["properties"]
        .as_object_mut()
        .expect("query output schema has object properties");
    properties.insert(
        "metric".to_owned(),
        json!({ "type": "string", "enum": ["COSINE", "EUCLIDEAN", "DOT"] }),
    );
    properties.insert(
        "k".to_owned(),
        json!({ "type": "integer", "minimum": 1, "maximum": 1000 }),
    );
    properties.insert(
        "used_index".to_owned(),
        json!({ "type": ["boolean", "null"], "description": "Null when this bounded read did not inspect an execution plan; never inferred from a requested index." }),
    );
    schema["required"] = json!(["columns", "row_count", "metric", "k", "used_index"]);
    schema
}

fn diff_source_schema(description: &str) -> Value {
    json!({
        "type": "object",
        "description": description,
        "properties": {
            "profile": { "type": "string", "description": "Connection profile this side was read from, for a cross-database diff." },
            "scn": { "type": "integer", "minimum": 1, "description": "System change number this side was read as of, when it was a flashback read." }
        },
        "additionalProperties": false
    })
}

fn diff_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "columns": {
                "type": "array",
                "description": "Column names in the compared query shape.",
                "items": { "type": "string" }
            },
            "keyed": {
                "type": "boolean",
                "description": "True when rows were aligned by explicit/inferred key columns and changed[] is meaningful."
            },
            "key_columns": {
                "type": "array",
                "description": "Key columns used for row alignment. Empty means keyless multiset diff.",
                "items": { "type": "string" }
            },
            "added": {
                "type": "array",
                "description": "Rows present on side B but not on side A.",
                "items": row_object_schema()
            },
            "removed": {
                "type": "array",
                "description": "Rows present on side A but not on side B.",
                "items": row_object_schema()
            },
            "changed": {
                "type": "array",
                "description": "Key-aligned row changes; empty for keyless diffs.",
                "items": {
                    "type": "object",
                    "properties": {
                        "key": row_object_schema(),
                        "before": row_object_schema(),
                        "after": row_object_schema()
                    },
                    "required": ["key", "before", "after"],
                    "additionalProperties": false
                }
            },
            "row_count_a": { "type": "integer", "minimum": 0 },
            "row_count_b": { "type": "integer", "minimum": 0 },
            "truncated": {
                "type": "boolean",
                "description": "True when either compared page hit a row/byte cap before all rows were compared."
            },
            "source_a": diff_source_schema("Where side A was read from."),
            "source_b": diff_source_schema("Where side B was read from."),
            "mask_certificates": {
                "type": "object",
                "description": "Present when result masking transformed either flashback page: before/after mask-decision certificates with audit entry hashes.",
                "additionalProperties": true
            }
        },
        "required": ["columns", "keyed", "key_columns", "added", "removed", "changed", "row_count_a", "row_count_b", "truncated"],
        "additionalProperties": false
    })
}

/// The Arc I reversible-workspace tools all report the same workspace view plus
/// their own per-tool fields.
fn workspace_output_schema(extra: &[(&str, Value)]) -> Value {
    let mut properties = json!({
        "workspace": {
            "type": "object",
            "description": "The pinned session's reversible workspace after this call.",
            "properties": {
                "open": { "type": "boolean", "description": "True while checkpoints are live. Commits, DDL/Admin, EXPLAIN PLAN cost estimation, and flashback reads are refused until the workspace is closed." },
                "checkpoints": { "type": "array", "items": { "type": "string" }, "description": "Live checkpoints, oldest first." },
                "held_statements": { "type": "integer", "minimum": 0, "description": "Uncommitted statements held in the workspace." }
            },
            "required": ["open", "checkpoints", "held_statements"],
            "additionalProperties": false
        }
    });
    let mut required = vec!["workspace"];
    if let Value::Object(map) = &mut properties {
        for (key, schema) in extra {
            map.insert((*key).to_owned(), schema.clone());
            required.push(key);
        }
    }
    object_schema(properties, &required)
}

fn explain_plan_output_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "plan": {
                "type": "array",
                "description": "Rows returned by DBMS_XPLAN.DISPLAY, usually keyed by PLAN_TABLE_OUTPUT.",
                "items": row_object_schema()
            },
            "diagnostic_write": {
                "type": "object",
                "properties": {
                    "statement": { "type": "string", "enum": ["EXPLAIN PLAN"] },
                    "writes": { "type": "string", "enum": ["PLAN_TABLE"] },
                    "statement_id": { "type": "string", "pattern": "^OMCP_[A-Z0-9]{24}$" },
                    "required_level": { "type": "string", "enum": ["READ_WRITE"] },
                    "explicitly_allowed": { "type": "boolean" },
                    "savepoint": { "type": "string", "enum": ["OMCP_EXPLAIN_PLAN"] },
                    "rolled_back": { "type": "boolean", "const": true }
                },
                "required": ["statement", "writes", "statement_id", "required_level", "explicitly_allowed", "savepoint", "rolled_back"],
                "additionalProperties": false
            },
            "cost_estimate": {
                "type": "object",
                "description": "Additive, observational optimizer estimates for the plan just written, scoped to the same plan DBMS_XPLAN.DISPLAY shows. Present only when PLAN_TABLE exposes the cost columns. These are RELATIVE optimizer estimates for ranking plans, not wall-clock time and not a guarantee; cost/cardinality/bytes may be null (no statistics or RULE mode).",
                "properties": {
                    "rows": {
                        "type": "array",
                        "description": "Per plan-line estimates, ordered by PLAN_TABLE.ID.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "id": { "type": "integer", "description": "PLAN_TABLE.ID (0 is the plan root)." },
                                "cost": { "type": ["integer", "null"], "description": "Relative optimizer cost for this line, or null." },
                                "cardinality": { "type": ["integer", "null"], "description": "Estimated rows for this line, or null." },
                                "bytes": { "type": ["integer", "null"], "description": "Estimated bytes for this line, or null." }
                            },
                            "required": ["id", "cost", "cardinality", "bytes"],
                            "additionalProperties": false
                        }
                    },
                    "summary": {
                        "type": "object",
                        "description": "The plan root (id=0) totals for the whole plan.",
                        "properties": {
                            "total_cost": { "type": ["integer", "null"] },
                            "total_cardinality": { "type": ["integer", "null"] },
                            "total_bytes": { "type": ["integer", "null"] }
                        },
                        "required": ["total_cost", "total_cardinality", "total_bytes"],
                        "additionalProperties": false
                    },
                    "note": { "type": "string", "description": "Reminder that the figures are relative optimizer estimates, not measured runtime." }
                },
                "required": ["rows", "summary", "note"],
                "additionalProperties": false
            },
            "cost_estimate_unavailable": {
                "type": "string",
                "description": "Present instead of cost_estimate when the PLAN_TABLE cost read could not be produced (e.g. an ancient/RULE-mode database missing a cost column); explains why, and the EXPLAIN plan itself is still returned."
            }
        },
        "required": ["plan", "diagnostic_write"],
        "additionalProperties": false
    })
}

/// Build the public tool registry. Each descriptor carries a hand-written
/// argument JSON-Schema mirroring the matching `dispatch` arg struct so an
/// agent can construct a call first-try.
pub fn tool_registry() -> ToolRegistry {
    let mut registry = ToolRegistry::new();

    registry.register(
        ToolDescriptor::new(
            "oracle_list_profiles",
            ToolTier::FoundationStatic,
            "List configured connection profiles without exposing connect strings, usernames, or credential references.",
        )
        .with_input_schema(object_schema(json!({}), &[])),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_connection_info",
            ToolTier::FoundationLiveDb,
            "Describe the active profile, its effective MCP access (operating level, profile max_level, protected status, and whether writes are permitted now), and Oracle connection state. Database open_mode/read_only describe the Oracle target, not granted access. When live metadata is unavailable, returns connected=false with a structured connection_error and next_actions.",
        )
        .with_input_schema(object_schema(json!({}), &[]))
        .with_output_schema(connection_info_output_schema()),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_switch_profile",
            ToolTier::FoundationLiveDb,
            "Reconnect this MCP server to another configured profile by name and report that profile's effective MCP access. Oracle database open_mode/read_only describe the target database, not granted access.",
        )
        .with_input_schema(object_schema(
            json!({
                "profile": { "type": "string", "description": "Configured profile name from oracle_list_profiles." },
                "db": { "type": "string", "description": "Alias for profile for compatibility with older clients. Prefer profile." }
            }),
            &["profile"],
        ))
        .with_output_schema(connection_info_output_schema()),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_set_session_level",
            ToolTier::FoundationStatic,
            "Preview or apply a temporary session operating-level elevation within the active profile ceiling, or drop back to READ_ONLY.",
        )
        .with_approval_action(ApprovalAction::SetSessionLevel)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "level": { "type": "string", "enum": ["READ_WRITE", "DDL", "ADMIN", "READ_ONLY"], "description": "Target level: READ_WRITE, DDL, or ADMIN. READ_ONLY drops any active elevation." },
                    "target_level": { "type": "string", "enum": ["READ_WRITE", "DDL", "ADMIN", "READ_ONLY"], "description": "Alias for level." },
                    "ttl_seconds": { "type": "integer", "minimum": 1, "maximum": 3600, "description": "Temporary elevation window in seconds (default 900, hard cap 3600)." },
                    "execute": { "type": "boolean", "description": "Default false previews the level change and returns a confirmation token. Set true with confirm to apply elevation." },
                    "action": { "type": "string", "enum": ["preview", "apply", "drop", "status"], "description": "Optional action: preview, apply, drop, or status. Omit for preview/apply based on execute." }
                }),
                &[confirm_trio("Confirmation token returned by preview. Required when execute=true raises the level.")],
            ),
            &["level"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new("oracle_request_grant", ToolTier::FoundationLiveDb,
            "Request a temporary UPDATE or DELETE grant on one table. Preview checks the predicate and impact. Apply uses the caller's single-use self-confirmation. Status lists redacted scopes and drop revokes a grant.")
        .with_approval_action(ApprovalAction::GrantCreate)
        .with_input_schema(request_grant_input_schema())
        .with_output_schema(json!({"type":"object","properties":{
            "action":{"enum":["preview","apply","status","drop"]},"approval_mode":{"const":"self_confirmation"},
            "scope_digest":{"type":"string"},"impact":{"type":"object"},"confirm":{"type":"string"},
            "grant":{"type":"string"},"grants":{"type":"array"},"changed":{"type":"boolean"},"revoked":{"type":"boolean"},
            "approved_by":{"const":"agent_self_confirmation"},"limits":{"type":"object"},
            "ttl_seconds":{"type":"integer"},"expires_at_unix_seconds":{"type":"integer","description":"Wall-clock display of the monotonic grant expiry."}
        },"required":["action","approval_mode"]}))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_query",
            ToolTier::FoundationLiveDb,
            "Run a read-only SELECT with positional binds; paginated and row/byte capped.",
        )
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "sql": { "type": "string", "description": "A single read-only SELECT. Use :1, :2 … for binds." },
                    "binds": {
                        "type": "array",
                        "description": "Positional bind values (string | number | bool | null) for :1, :2 …",
                        "items": {}
                    },
                    "max_query_cost": { "type": "integer", "minimum": 1, "description": "Optional per-call optimizer-cost ceiling for this oracle_query call. It can only lower the active profile's max_query_cost. When an effective ceiling exists, oracle_query first runs an EXPLAIN PLAN diagnostic write and refuses before execution if the estimated root cost is unavailable or above the ceiling." },
                    "read_only_standby": { "type": "boolean", "description": "If true, refuse the max_query_cost estimation path because EXPLAIN PLAN writes PLAN_TABLE. Only meaningful when an effective max_query_cost is set. Defaults false." },
                    "allow_plan_table_write": { "type": "boolean", "description": "Default false. Must be true, with the active session at READ_WRITE, before max_query_cost may run EXPLAIN PLAN and write PLAN_TABLE for pre-execution cost estimation." },
                    "cursor": { "type": "string", "description": "Opaque pagination cursor from a prior truncated page (incremental fetch). Resuming with it yields the next page byte-identically." },
                    "format": { "type": "string", "enum": ["json", "arrow"], "description": "Inline result format. json (default) returns rows; arrow returns base64 Arrow IPC in arrow_ipc_b64 after the identical masking and audit path. Arrow and export/streaming are mutually exclusive." },
                    "streaming": { "type": "boolean", "description": "Deliver the result incrementally instead of one inline page. Over HTTP/SSE, scalar/self-contained rowsets emit one `event: row` frame per row; LOB, BFILE, and REF CURSOR values fall back to ordered cursor `event: chunk` frames. Mutually exclusive with export and as_of. Never affects the read-only classifier." },
                    "stream": { "type": "boolean", "description": "Legacy alias for streaming." },
                    "export": { "type": "boolean", "description": "Materialize the bounded result as a principal-bound oracle-export resource." },
                    "export_to_resource": { "type": "boolean", "description": "Legacy alias for export." },
                    "export_format": { "type": "string", "enum": ["csv", "json"], "description": "Export serialization when export=true: csv or json." },
                    "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum rows in this page / streamed chunk (default 200, hard cap 5000)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for max_rows for compatibility with older clients. Prefer max_rows." },
                    "max_result_bytes": { "type": "integer", "minimum": 1, "maximum": 26214400, "description": "Maximum compact JSON bytes across row objects in this page (default 10485760, hard cap 26214400; excludes columns, pagination metadata, and the outer MCP envelope)." },
                    "max_col_width": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Compatibility text cap for ordinary text/raw columns. Truncated values are returned as { value, truncated, char_length }." },
                    "max_lob_chars": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Maximum CLOB characters to inline per cell (default 32768)." },
                    "max_blob_bytes": { "type": "integer", "minimum": 1, "maximum": 5242880, "description": "Maximum BLOB bytes to inline per cell as base64 (default 1048576)." },
                    "deep_decode": { "type": "boolean", "description": "Opt into larger capped ARRAY/JSON/VECTOR structured decode limits. Default false keeps safe caps." },
                    "max_structured_rows": { "type": "integer", "minimum": 1, "maximum": 10000, "description": "Maximum direct entries decoded from one structured ARRAY/JSON node. Values above the safe default require deep_decode=true." },
                    "max_structured_cells": { "type": "integer", "minimum": 1, "maximum": 100000, "description": "Maximum structured value nodes decoded from one structured cell. Values above the safe default require deep_decode=true." },
                    "max_structured_bytes": { "type": "integer", "minimum": 1, "maximum": 5242880, "description": "Maximum compact JSON bytes decoded from one structured node. Values above the safe default require deep_decode=true." },
                    "max_structured_depth": { "type": "integer", "minimum": 1, "maximum": 32, "description": "Maximum ARRAY/JSON recursion depth decoded inside one structured cell. Values above the safe default require deep_decode=true." },
                    "numbers_as_float": { "type": "boolean", "description": "Emit numeric values as JSON numbers where possible. Default false preserves Oracle NUMBER losslessly as strings." },
                    "as_of": {
                        "type": "object",
                        "description": "Flashback / AS-OF read: run this SELECT against a PAST committed snapshot. Pass a NORMAL SELECT (never hand-written AS OF SQL); the base query is proven read-only first, then bounded in a DBMS_FLASHBACK window (the scn/timestamp is bound, never interpolated). Set exactly one of scn or timestamp. Requires the Oracle FLASHBACK privilege (a missing grant surfaces as ORA-01031).",
                        "properties": {
                            "scn": { "type": "integer", "minimum": 1, "description": "System change number to read as of (the deterministic form)." },
                            "timestamp": { "type": "string", "description": "Wall-clock time to read as of, \"YYYY-MM-DD HH24:MI:SS\" (a T date/time separator is also accepted). Oracle resolves it to the nearest SCN (~3s granularity)." }
                        },
                        "additionalProperties": false
                    }
                }),
                &[timeout_seconds_prop()],
            ),
            &["sql"],
        ))
        .with_output_schema(query_output_schema()),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_semantic_search",
            ToolTier::FoundationLiveDb,
            "Run a bounded, fail-closed 23ai vector search through the same policy, semantic-resolution, masking, and audit path as oracle_query.",
        )
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "over": {
                        "type": "object",
                        "description": "The local table and VECTOR column to search. Identifiers must be simple unquoted names and are live-resolved before execution.",
                        "properties": {
                            "owner": { "type": "string", "description": "Optional schema owner; defaults to the current schema." },
                            "table": { "type": "string", "description": "Table containing the VECTOR column." },
                            "column": { "type": "string", "description": "VECTOR column used only for distance ordering." }
                        },
                        "required": ["table", "column"],
                        "additionalProperties": false
                    },
                    "query_vector": { "type": "array", "minItems": 1, "maxItems": 16384, "description": "Numeric query vector. Exactly one of query_vector or query_text is required in this tool generation.", "items": { "type": "number" } },
                    "query_text": { "type": "string", "minLength": 1, "maxLength": 32768, "description": "Embedded only by exactly one visible local ONNX model after COMPATIBLE >= 23.4 is proven. Otherwise returns typed requires_23ai or no_in_db_model; it never falls back to client embedding." },
                    "k": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Top-k result count (default 10, hard cap 1000)." },
                    "metric": { "type": "string", "enum": ["COSINE", "EUCLIDEAN", "DOT"], "description": "VECTOR_DISTANCE metric (default COSINE)." },
                    "filter": {
                        "type": "object",
                        "description": "Optional governed hybrid predicate. Only equality is supported: the server validates column as a simple identifier and binds value; raw SQL, OR/IN fragments, and caller-provided operators are refused.",
                        "properties": {
                            "column": { "type": "string", "description": "One local table column to constrain." },
                            "value": {
                                "description": "One scalar value bound into the equality predicate; never SQL text.",
                                "anyOf": [
                                    { "type": "string" },
                                    { "type": "number" },
                                    { "type": "boolean" },
                                    { "type": "null" }
                                ]
                            }
                        },
                        "required": ["column", "value"],
                        "additionalProperties": false
                    }
                }),
                &[timeout_seconds_prop()],
            ),
            &["over", "query_vector"],
        ))
        .with_output_schema(semantic_search_output_schema()),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_diff",
            ToolTier::FoundationLiveDb,
            "Diff one proven read-only SELECT across two Oracle SCNs, or across two databases.",
        )
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "sql": { "type": "string", "description": "A single read-only SELECT/WITH. The same proven SQL is run on both compared sides; it is classified as a read against each database it runs on." },
                    "binds": {
                        "type": "array",
                        "description": "Positional bind values (string | number | bool | null) for :1, :2 …",
                        "items": {}
                    },
                    "scn_a": { "anyOf": [{ "type": "integer", "minimum": 1 }, { "type": "string", "pattern": "^[0-9]+$" }], "description": "System change number for side A. A decimal string is accepted so the lossless NUMBER string returned by oracle_query can be captured directly; it must fit an unsigned 64-bit integer. Required with scn_b when comparing one database at two points in time; optional in cross-database mode, where it pins side A to a flashback read instead of the current committed state." },
                    "scn_b": { "anyOf": [{ "type": "integer", "minimum": 1 }, { "type": "string", "pattern": "^[0-9]+$" }], "description": "System change number for side B. See scn_a." },
                    "profile_a": { "type": "string", "description": "Connection profile for side A. Supplying profile_a and profile_b selects cross-database mode: the same proven read runs against two databases (e.g. prod vs staging), each classified against its own catalog and masked under its own egress policy. Only profiles this server exposes can be named." },
                    "profile_b": { "type": "string", "description": "Connection profile for side B. See profile_a." },
                    "db_a": { "type": "string", "description": "Alias for profile_a." },
                    "db_b": { "type": "string", "description": "Alias for profile_b." },
                    "key": {
                        "type": "array",
                        "description": "Optional result-column names used to align rows and report changed[]. If omitted, oracle_diff infers a primary key only for a single resolved local table; otherwise it falls back to keyless add/remove.",
                        "items": { "type": "string" }
                    },
                    "keys": {
                        "type": "array",
                        "description": "Alias for key.",
                        "items": { "type": "string" }
                    },
                    "key_columns": {
                        "type": "array",
                        "description": "Alias for key.",
                        "items": { "type": "string" }
                    },
                    "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum rows compared from each side (default 200, hard cap 5000)." },
                    "max_result_bytes": { "type": "integer", "minimum": 1, "maximum": 26214400, "description": "Maximum compact JSON bytes per compared side (default 10485760, hard cap 26214400)." },
                    "max_col_width": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Compatibility text cap for ordinary text/raw columns. Truncated values are returned as { value, truncated, char_length }." },
                    "max_lob_chars": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Maximum CLOB characters to inline per cell (default 32768)." },
                    "max_blob_bytes": { "type": "integer", "minimum": 1, "maximum": 5242880, "description": "Maximum BLOB bytes to inline per cell as base64 (default 1048576)." },
                    "numbers_as_float": { "type": "boolean", "description": "Emit numeric values as JSON numbers where possible. Default false preserves Oracle NUMBER losslessly as strings." }
                }),
                &[timeout_seconds_prop()],
            ),
            &["sql", "scn_a", "scn_b"],
        ))
        .with_output_schema(diff_output_schema()),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_preview_sql",
            ToolTier::FoundationStatic,
            "Classify SQL without executing the candidate and bind the exact SQL, typed binds, commit/hold mode, output caps and timeout into any confirmation. Changing one requires a new preview. Supported UPDATE/DELETE previews may run a separately audited, guarded COUNT read and return an advisory snapshot estimate with SCN bounds; unavailable rows never become zero. Admitted DDL previews include dependency closure and predicted invalidations, bounded to depth 10 and 1000 dependents; truncation and uncertainty are explicit, and unavailable observations do not change approval.",
        )
        .with_approval_action(ApprovalAction::ExecuteStatement)
        .with_input_schema(object_schema(preview_sql_properties(), &["sql"])),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_execute",
            ToolTier::FoundationLiveDb,
            "Execute one non-read SQL statement through the classifier and active profile gate; DML rolls back by default and returns observed_rows separately from any preview estimate. Commits, held DML and non-transactional effects such as sequence NEXTVAL require a confirmation from oracle_preview_sql for the exact SQL, typed binds, commit/hold mode, output caps and timeout; a change requires re-preview. Visible at READ_ONLY only when the effective profile/OAuth ceiling permits READ_WRITE; visibility grants no authority. An explicit scoped_grant selects the scoped-grant path with no session-level fallback. Query-shaped NEXTVAL is refused because this path does not fetch rows. Engine-free caller PL/SQL is limited to NULL and literal/bind-only SYS.DBMS_OUTPUT.PUT_LINE statements; explicit CALL remains refused until its runtime target can be resolved exactly.",
        )
        .with_approval_action(ApprovalAction::ExecuteStatement)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "sql": { "type": "string", "description": "A single non-read SQL statement. Use :1, :2 … for binds. Submit static DML directly; engine-free caller PL/SQL is limited to NULL and literal/bind-only SYS.DBMS_OUTPUT.PUT_LINE statements, and explicit CALL is refused." },
                    "binds": {
                        "type": "array",
                        "description": "Positional bind values (string | number | bool | null) for :1, :2 …",
                        "items": {}
                    },
                    "commit": { "type": "boolean", "description": "Default false rolls back transactional DML, but non-transactional effects such as sequence NEXTVAL persist and still require confirm from oracle_preview_sql. Set true only to commit; DDL/Admin statements require true because Oracle cannot rollback them." },
                    "hold": { "type": "boolean", "description": "Default false. Set true to leave this statement's effect pending inside the open reversible workspace instead of rolling it back, so oracle_undo_to can walk it back to a checkpoint. Requires a live oracle_checkpoint and a matching oracle_preview_sql confirmation, refuses DDL/Admin (Oracle commits those implicitly), and is mutually exclusive with commit. Held work is uncommitted and can only be undone: while the workspace is open every committing operation is refused." },
                    "scoped_grant": { "type": "string", "description": "Explicit signed reference to one scoped grant. Its presence selects grant authorization; an invalid grant never falls back to the session level. Grant execution is unavailable until scoped enforcement is installed." }
                }),
                &[
                    confirm_trio("Execution confirmation token from oracle_preview_sql.execute_confirmation.confirm. Required when commit=true, hold=true, or the statement has a non-transactional effect such as sequence NEXTVAL even with commit=false."),
                    dbms_output_props("Default false. When true, enables DBMS_OUTPUT before execution and returns bounded captured lines after commit/rollback. Caller PL/SQL must use literal/bind-only SYS.DBMS_OUTPUT.PUT_LINE statements."),
                    timeout_seconds_prop(),
                ],
            ),
            &["sql"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_checkpoint",
            ToolTier::FoundationLiveDb,
            "Establish a named checkpoint (a native Oracle SAVEPOINT) on this session, opening the reversible workspace: oracle_execute with hold=true and a matching preview confirmation leaves DML pending instead of rolling it back, and oracle_undo_to walks it back. Requires READ_WRITE. While the workspace is open the server refuses every operation that would end the transaction — commits, implicitly-committing DDL/Admin, EXPLAIN PLAN cost estimation, and flashback reads — so held work can only ever be undone, never committed by another statement.",
        )
        .with_input_schema(object_schema(
            json!({
                "name": { "type": "string", "description": "Checkpoint name: a bare Oracle identifier (a letter followed by letters, digits, or underscores, at most 30 characters). Case-insensitive. Must not already be live on this session." }
            }),
            &["name"],
        ))
        .with_output_schema(workspace_output_schema(&[
            ("checkpoint", json!({ "type": "string", "description": "The established checkpoint, upper-cased." })),
            ("statement", json!({ "type": "string", "description": "The exact SAVEPOINT statement the server issued." })),
        ]))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_undo_to",
            ToolTier::FoundationLiveDb,
            "Undo the reversible workspace: ROLLBACK TO SAVEPOINT <name> discards every held statement executed after that checkpoint and releases the checkpoints stacked above it, leaving the transaction open. Omit name to discard the whole workspace with a full rollback. Undo never commits anything.",
        )
        .with_input_schema(object_schema(
            json!({
                "name": { "type": "string", "description": "Checkpoint to undo to, from oracle_checkpoint. Omit to discard the entire workspace (a full ROLLBACK that undoes every held statement and releases every checkpoint)." },
                "checkpoint": { "type": "string", "description": "Alias for name." }
            }),
            &[],
        ))
        .with_output_schema(workspace_output_schema(&[
            ("undone_to", json!({ "type": ["string", "null"], "description": "The checkpoint rolled back to, or null when the whole workspace was discarded." })),
            ("statement", json!({ "type": "string", "description": "The exact ROLLBACK statement the server issued." })),
            ("discarded_statements", json!({ "type": "integer", "minimum": 0, "description": "Held statements whose effects this undo discarded." })),
            ("released_checkpoints", json!({ "type": "array", "items": { "type": "string" }, "description": "Checkpoints Oracle erased because they were established after the target." })),
        ]))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_preview_dml",
            ToolTier::FoundationLiveDb,
            "Dry-run supported DML only when the current level admits it and a complete mutation closure proves reversible effects. The server uses a savepoint and rolls back by default. Otherwise sandbox reports not_applicable with level_below_required or untrusted_triggers, without executing the candidate; unknown rows are never zero. Sequence advancement, autonomous work, transaction control and other unproven effects refuse the sandbox. An optional witness is separately proven read-only and shows rows before and after. Later execution re-classifies and re-gates the statement; the preview grants no authority.",
        )
        .with_approval_action(ApprovalAction::PreviewDmlSandbox)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "sql": { "type": "string", "description": "A single DML statement. The sandbox currently supports proven local-table UPDATE/DELETE; other shapes return not_applicable. Use :1, :2 … for binds. DDL cannot be dry-run: Oracle commits it implicitly." },
                    "binds": {
                        "type": "array",
                        "description": "Positional bind values (string | number | bool | null) for :1, :2 …",
                        "items": {}
                    },
                    "commit": { "type": "boolean", "description": "Execution intent recorded in the action envelope; this sandbox always rolls back." },
                    "hold": { "type": "boolean", "description": "Execution intent recorded in the action envelope; this sandbox never holds work." },
                    "scoped_grant": { "type": "string", "description": "Explicit grant reference bound into the action envelope; the sandbox never uses it for authority." },
                    "witness": { "type": "string", "description": "Optional read-only SELECT run inside the sandbox before and after the DML, so the response can show the rows it changed. Proven read-only by the same classifier as oracle_query." },
                    "witness_sql": { "type": "string", "description": "Alias for witness." },
                    "witness_binds": {
                        "type": "array",
                        "description": "Positional bind values for the witness SELECT.",
                        "items": {}
                    },
                    "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Row cap for each witness read (default: the profile page size, ceiling 5000). A larger request is clamped to the ceiling and the response says so; when the witness hits the cap the response also flags witness_truncated, because the rows shown are then not the whole set." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Compatibility alias for max_rows." }
                }),
                &[
                    dbms_output_props("Output-capture intent recorded in the action envelope; the sandbox does not return DBMS_OUTPUT."),
                    timeout_seconds_prop(),
                ],
            ),
            &["sql"],
        ))
        .with_output_schema(json!({
            "type": "object",
            "properties": {
                "previewed": { "type": "boolean", "description": "True when the statement was executed in the sandbox and rolled back." },
                "reversible": { "type": "boolean", "description": "False when the statement has an effect the sandbox cannot take back; it is then refused, not run." },
                "sandbox": {
                    "oneOf": [
                        { "type":"object", "properties": { "status":{"const":"computed"}, "value":{"type":"integer","minimum":0} }, "required":["status","value"], "additionalProperties":false },
                        { "type":"object", "properties": { "status":{"const":"not_applicable"}, "reason":{"enum":["level_below_required","untrusted_triggers"]} }, "required":["status","reason"], "additionalProperties":false }
                    ],
                    "description":"The sandbox count or the typed reason no sandbox ran."
                },
                "rows_affected": { "type": "integer", "minimum": 0, "description": "Rows the DML changed inside the sandbox. Absent when no sandbox ran." },
                "before": { "type": "object", "description": "Witness rows read inside the sandbox before the DML.", "additionalProperties": true },
                "after": { "type": "object", "description": "Witness rows read inside the sandbox after the DML, before the rollback.", "additionalProperties": true },
                "cannot_undo": { "type": "array", "items": { "type": "string" }, "description": "Effects that would escape the rollback. Non-empty means the statement was NOT run." },
                "rolled_back": { "type": "boolean" },
                "committed": { "type": "boolean", "enum": [false] },
                "required_level": { "type": "string" },
                "danger": { "type": "string" },
                "next_step": { "type": "string" }
            },
            "required": ["sandbox", "previewed", "reversible", "rolled_back", "committed"],
            "additionalProperties": true
        }))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_compile_object",
            ToolTier::FoundationLiveDb,
            "Preview or compile one PL/SQL/view object through the active DDL profile gate; preview is the default and execution requires the returned confirmation token. Preview impact includes transitive dependencies and predicted invalidations, capped at depth 10 and 1000 dependents, with explicit truncation and uncertainty.",
        )
        .with_approval_action(ApprovalAction::CompileObject)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "object_type": { "type": "string", "enum": oraclemcp_db::compile_object_types(), "description": "Oracle object type to compile; VIEW supports validation only." },
                    "owner": { "type": "string", "description": "Optional schema owner. Defaults to the current schema when available." },
                    "name": { "type": "string", "description": "Object name. May be OWNER.NAME." },
                    "object_name": { "type": "string", "description": "Runtime compatibility alias for name; schema clients should supply name." },
                    "plscope": { "type": "boolean", "description": "Apply PL/Scope identifier and statement collection to this PL/SQL unit only. Invalid for VIEW. Default false." },
                    "warnings": { "type": "boolean", "description": "Apply PLSQL_WARNINGS='ENABLE:ALL' to this PL/SQL unit only. Invalid for VIEW. Default false." },
                    "enable_warnings": { "type": "boolean", "description": "Alias for warnings." },
                    "execute": { "type": "boolean", "description": "Default false returns a preview and confirmation token. Set true only with confirm to run the compile statements." }
                }),
                &[
                    confirm_trio("Confirmation token returned by the preview for this exact object/profile/options. Required when execute=true."),
                    timeout_seconds_prop(),
                ],
            ),
            &["object_type", "name"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_create_or_replace",
            ToolTier::FoundationLiveDb,
            "Preview or apply one CREATE OR REPLACE statement through the classifier and active DDL profile gate. Preview impact includes transitive dependencies and predicted invalidations, capped at depth 10 and 1000 dependents, with explicit truncation and uncertainty.",
        )
        .with_approval_action(ApprovalAction::CreateOrReplace)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "source_code": { "type": "string", "description": "Full CREATE OR REPLACE statement." },
                    "sql": { "type": "string", "description": "Runtime compatibility alias for source_code." },
                    "ddl": { "type": "string", "description": "Runtime compatibility alias for source_code." },
                    "execute": { "type": "boolean", "description": "Default false previews only. Set true with confirm to apply." },
                    "include_errors": { "type": "boolean", "description": "After execute, include current compile errors for the detected object when possible. Default true." }
                }),
                &[
                    confirm_trio("Confirmation token returned by preview. Required when execute=true."),
                    timeout_seconds_prop(),
                ],
            ),
            &["source_code"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_patch_source",
            ToolTier::FoundationLiveDb,
            "Preview or apply an exact old_text to new_text replacement against one stored source object; preview refetches the current source and execute uses the existing DDL confirmation gate. Preview impact includes transitive dependencies and predicted invalidations, capped at depth 10 and 1000 dependents, with explicit truncation and uncertainty.",
        )
        .with_approval_action(ApprovalAction::PatchSource)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "owner": { "type": "string", "description": "Optional schema owner. Defaults to the current schema when available." },
                    "name": { "type": "string", "description": "Object name. May be OWNER.NAME." },
                    "object_name": { "type": "string", "description": "Runtime compatibility alias for name; schema clients should supply name." },
                    "object_type": { "type": "string", "enum": oraclemcp_db::patch_source_object_types(), "description": "Optional source type override. Defaults to PACKAGE BODY." },
                    "old_text": { "type": "string", "description": "Exact non-empty text to replace. It must match the current source exactly once." },
                    "search_text": { "type": "string", "description": "Alias for old_text." },
                    "new_text": { "type": "string", "description": "Replacement text. May be empty to delete the matched text." },
                    "replacement": { "type": "string", "description": "Alias for new_text." },
                    "max_chars": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Maximum source characters to fetch before patching (default 1000000)." },
                    "execute": { "type": "boolean", "description": "Default false previews only. Set true with confirm to apply." },
                    "include_errors": { "type": "boolean", "description": "After execute, include current compile errors for the patched object when possible. Default true." }
                }),
                &[
                    confirm_trio("Confirmation token returned by preview. Required when execute=true."),
                    timeout_seconds_prop(),
                ],
            ),
            &["object_type", "name", "old_text", "new_text"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_change_request",
            ToolTier::FoundationLiveDb,
            "Open a child edition, stage editioned code on a dedicated child connection, or inspect a change request. Open and stage require preview and confirmation.",
        )
        .with_approval_action(ApprovalAction::ExecuteStatement)
        .with_input_schema(json!({
            "type": "object",
            "properties": {
                "action": { "type": "string", "enum": ["open", "stage", "status"] },
                "base_edition": { "type": "string", "description": "The current database default edition." },
                "child_edition": { "type": "string", "description": "The name of the child edition to create." },
                "confirm": { "type": "string", "description": "Single-use token from the preview of this action." },
                "source_code": { "type": "string", "description": "One complete CREATE OR REPLACE definition to stage." },
                "change_request_id": { "type": "string", "description": "The ID returned by confirmed open." }
            },
            "additionalProperties": false,
            "required": ["action"],
            "if": { "properties": { "action": { "const": "open" } } },
            "then": { "required": ["base_edition", "child_edition"], "properties": {"change_request_id": false, "source_code":false} },
            "else": {
                "if":{"properties":{"action":{"const":"stage"}}},
                "then":{"required":["change_request_id","source_code"],"properties":{"base_edition":false,"child_edition":false}},
                "else":{"required":["change_request_id"],"properties":{"base_edition":false,"child_edition":false,"confirm":false,"source_code":false}}
            }
        }))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_list_schemas",
            ToolTier::FoundationLiveDb,
            "List schemas that own objects visible to this session, optionally filtered by name.",
        )
        .with_input_schema(object_schema(
            json!({
                "name_like": { "type": "string", "description": "Optional SQL LIKE pattern for schema names (case-insensitive), e.g. APP%." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum schemas to return (default 200, hard cap 5000)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for max_rows for compatibility with older clients. Prefer max_rows." }
            }),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_schema_inspect",
            ToolTier::FoundationLiveDb,
            "List objects in the current schema, one owner, or all accessible schemas, with optional type/name filters.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Omit for current schema; use * for all accessible schemas." },
                "object_type": { "type": "string", "enum": oraclemcp_db::catalog_object_types(), "description": "Optional exact Oracle object type filter." },
                "name_like": { "type": "string", "description": "Optional SQL LIKE pattern for object_name, e.g. EMP%." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum objects to return (default 500, hard cap 5000)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for max_rows for compatibility with older clients. Prefer max_rows." },
                "cursor": { "type": "string", "description": "Opaque pagination cursor from a prior truncated page." }
            }),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_search_objects",
            ToolTier::FoundationLiveDb,
            "Unified read-only object search/inspection with a detail_level. names=identifiers only; summary=+column count, comments, and the optimizer ALL_TABLES.NUM_ROWS row-count ESTIMATE (gathered statistics, never COUNT(*) — may be stale, reported via stats_stale/last_analyzed); standard (default)=+columns; full=+indexes. fleet=true searches the names-only index across MCP-visible profiles, applying each source profile's egress policy before merge and returning no profile roster or profile counts. Returns {count, results, truncated}. Owner/type/name filters are bound; quoted/case-sensitive identifiers are matched verbatim. Use object_types for a bound set of exact Oracle object types; it cannot be combined with object_type.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive for ordinary identifiers; quoted identifiers match verbatim). Omit or use * for all accessible schemas." },
                "object_type": { "type": "string", "enum": oraclemcp_db::catalog_object_types(), "description": "Deprecated single-type filter; use object_types for one or more exact Oracle object types." },
                "object_types": { "type": "array", "items": { "type": "string", "enum": oraclemcp_db::catalog_object_types() }, "uniqueItems": true, "minItems": 1, "description": "Exact Oracle object types to include. Cannot be combined with object_type." },
                "name_like": { "type": "string", "description": "Optional SQL LIKE pattern for object_name, e.g. EMP%." },
                "detail_level": { "type": "string", "enum": ["names", "summary", "standard", "full"], "description": "Enrichment level. names=identifiers only; summary=+column count + comments + the optimizer ALL_TABLES.NUM_ROWS estimate (NOT COUNT(*)); standard (default)=+columns; full=+indexes." },
                "detail": { "type": "string", "description": "Alias for detail_level." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum objects to return (default 100, hard cap 5000)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for max_rows for compatibility with older clients. Prefer max_rows." },
                "fleet": { "type": "boolean", "description": "Search the egress-safe unified fleet catalog. Fleet mode requires detail_level=names, applies each profile's own result-masking policy before aggregation, and intentionally returns no profile roster or profile-count metadata." }
            }),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_orient",
            ToolTier::FoundationLiveDb,
            "Return bounded orientation evidence: by default one cacheable snapshot for the active profile; fleet=true maps every MCP-visible profile independently with schema, version, freshness, drift, and typed UNREACHABLE/FAIL_CLOSED lane status. Dictionary reads are parameterized and read-only; include selects schema, fks, hot, freshness, and/or ddl (all by default). Every selected row list is capped and the response makes truncation explicit.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Omit or use * for all visible schemas." },
                "include": { "type": "array", "items": { "type": "string", "enum": ["schema", "fks", "hot", "freshness", "ddl"] }, "description": "Optional sections to return. Defaults to every section; ddl selects the recent_ddl field." },
                "fleet": { "type": "boolean", "description": "When true, orient every MCP-visible configured profile independently. Each profile is returned with REACHABLE, UNREACHABLE, or FAIL_CLOSED status; one unavailable lane never omits or fails the other lanes." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 250, "description": "Maximum rows for each selected orientation list (default 100). The response sets truncated=true and returns next_cursor when another bounded page may exist." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 250, "description": "Alias for max_rows." },
                "cursor": { "type": "string", "description": "Opaque continuation cursor returned by a truncated orient response. It is bound to this owner, include selection, fleet flag, and profile." }
            }),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_describe",
            ToolTier::FoundationLiveDb,
            "Describe a table/view's columns and constraint metadata.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Defaults to current schema when available." },
                "table": { "type": "string", "description": "Required table or view name. May be OWNER.TABLE." },
                "table_name": { "type": "string", "description": "Runtime compatibility alias for table; schema clients should supply table." },
                "name": { "type": "string", "description": "Runtime compatibility alias for table; schema clients should supply table." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum constraint rows to return (default 200, hard cap 5000)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for max_rows. Prefer max_rows." }
            }),
            &["table"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_describe_index",
            ToolTier::FoundationLiveDb,
            "Describe one index's metadata, indexed columns, and function-based expressions.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Defaults to current schema when available." },
                "name": { "type": "string", "description": "Required index name (case-insensitive)." },
                "index_name": { "type": "string", "description": "Runtime compatibility alias for name; schema clients should supply name." }
            }),
            &["name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_describe_trigger",
            ToolTier::FoundationLiveDb,
            "Describe one trigger's timing, event, target table, status, and body.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Defaults to current schema when available." },
                "name": { "type": "string", "description": "Required trigger name (case-insensitive)." },
                "trigger_name": { "type": "string", "description": "Runtime compatibility alias for name; schema clients should supply name." }
            }),
            &["name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_describe_view",
            ToolTier::FoundationLiveDb,
            "Describe one view's definition metadata and columns.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Defaults to current schema when available." },
                "name": { "type": "string", "description": "Required view name (case-insensitive)." },
                "view_name": { "type": "string", "description": "Runtime compatibility alias for name; schema clients should supply name." }
            }),
            &["name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_get_ddl",
            ToolTier::FoundationLiveDb,
            "Fetch an object's DDL via DBMS_METADATA.GET_DDL (allowlisted object types). Responses include full and returned character counts plus an explicit truncated flag; a long DDL prefix is never presented as a complete document.",
        )
        .with_input_schema(object_schema(
            json!({
                "object_type": { "type": "string", "enum": oraclemcp_db::ddl_object_types(), "description": "Allowlisted Oracle type for DBMS_METADATA.GET_DDL." },
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Defaults to current schema when available." },
                "name": { "type": "string", "description": "Required object name. May be OWNER.NAME." },
                "object_name": { "type": "string", "description": "Runtime compatibility alias for name; schema clients should supply name." }
            }),
            &["object_type", "name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_get_source",
            ToolTier::FoundationLiveDb,
            "Fetch an object's full source text or inclusive line range from ALL_SOURCE, or fetch a view definition from ALL_VIEWS.TEXT, with a character cap. Omit object_type to return every visible source variant for the object name.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Defaults to current schema when available." },
                "name": { "type": "string", "description": "Required object name. May be OWNER.NAME." },
                "object_name": { "type": "string", "description": "Runtime compatibility alias for name; schema clients should supply name." },
                "object_type": { "type": "string", "enum": oraclemcp_db::source_object_types(), "description": "Optional supported source type, including VIEW. When omitted, all visible source types for this name are returned." },
                "max_chars": { "type": "integer", "minimum": 1, "description": "Maximum source characters to return (default 1000000)." },
                "from_line": { "type": "integer", "minimum": 1, "description": "Optional first source line to return, inclusive. Pair with oracle_search_source's LINE result for ALL_SOURCE objects." },
                "to_line": { "type": "integer", "minimum": 1, "description": "Optional last source line to return, inclusive. Must not be lower than from_line." }
            }),
            &["name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_sample_rows",
            ToolTier::FoundationLiveDb,
            "Read arbitrary first rows of a table or view with a hard row cap. Projection and filtering are not supported; use oracle_query for filtered reads.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Defaults to current schema when available." },
                "table": { "type": "string", "description": "Required table or view name. May be OWNER.TABLE." },
                "table_name": { "type": "string", "description": "Runtime compatibility alias for table; schema clients should supply table." },
                "name": { "type": "string", "description": "Runtime compatibility alias for table; schema clients should supply table." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum rows to return (default 50, hard cap 1000)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Alias for max_rows for compatibility with older clients. Prefer max_rows." }
            }),
            &["table"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_read_clob",
            ToolTier::FoundationLiveDb,
            "Read one CLOB/NCLOB/text value by key with a character cap.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Defaults to current schema when available." },
                "table": { "type": "string", "description": "Required table or view name. May be OWNER.TABLE." },
                "table_name": { "type": "string", "description": "Runtime compatibility alias for table; schema clients should supply table." },
                "clob_column": { "type": "string", "description": "Required CLOB/NCLOB/text column name (case-insensitive)." },
                "clob_col": { "type": "string", "description": "Runtime compatibility alias for clob_column; schema clients should supply clob_column." },
                "pk_column": { "type": "string", "description": "Required key column name (case-insensitive)." },
                "pk_col": { "type": "string", "description": "Runtime compatibility alias for pk_column; schema clients should supply pk_column." },
                "pk_value": { "type": "string", "description": "Required key value bound as :1." },
                "pk_val": { "type": "string", "description": "Runtime compatibility alias for pk_value; schema clients should supply pk_value." },
                "max_chars": { "type": "integer", "minimum": 1, "description": "Maximum characters to return (default 1000000)." }
            }),
            &["table", "clob_column", "pk_column", "pk_value"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_compile_errors",
            ToolTier::FoundationLiveDb,
            "Retrieve compile errors for the current schema, an owner, or one object (ALL_ERRORS).",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Defaults to current schema when available." },
                "name": { "type": "string", "description": "Optional object name. May be OWNER.NAME. Omit to list all compile errors for the owner/current schema." },
                "object_name": { "type": "string", "description": "Alias for name for compatibility with older clients. Prefer name." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum compile errors to return (default 200, hard cap 5000)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for max_rows. Prefer max_rows." }
            }),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_search_source",
            ToolTier::FoundationLiveDb,
            "Full-text search across ALL_SOURCE for a needle (row- and line-capped).",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Defaults to current schema; use * for all visible source." },
                "needle": { "type": "string", "description": "Case-insensitive substring to find in source text." },
                "object_type": { "type": "string", "enum": oraclemcp_db::source_search_object_types(), "description": "Optional ALL_SOURCE object type filter." },
                "name_like": { "type": "string", "description": "Optional SQL LIKE pattern for source object names, e.g. EMP%." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum matching source lines to return (default 200, hard cap 5000)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for max_rows for compatibility with older clients. Prefer max_rows." },
                "max_line_chars": { "type": "integer", "minimum": 16, "maximum": 4000, "description": "Maximum characters retained from each matching source line (default 500). Longer lines end with an explicit truncation marker; use oracle_get_source with from_line/to_line for the exact source range." }
            }),
            &["needle"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_plscope_inspect",
            ToolTier::FoundationLiveDb,
            "Inspect PL/Scope identifier and SQL statement metadata for one PL/SQL object when ALL_IDENTIFIERS/ALL_STATEMENTS are populated.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner (case-insensitive). Defaults to current schema when available." },
                "name": { "type": "string", "description": "Object name. May be OWNER.NAME. Required unless object_name is supplied." },
                "object_name": { "type": "string", "description": "Alias for name for compatibility. Prefer name." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum identifiers and SQL statements per array (default 200, hard cap 5000)." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for max_rows. Prefer max_rows." }
            }),
            &["name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_explain_plan",
            ToolTier::FoundationLiveDb,
            "Explicit diagnostic-write EXPLAIN PLAN for a vetted SELECT; writes PLAN_TABLE, requires READ_WRITE plus allow_plan_table_write, and is disabled on read-only standby.",
        )
        .with_input_schema(object_schema(
            json!({
                "sql": { "type": "string", "description": "A read-only SELECT to explain." },
                "read_only_standby": { "type": "boolean", "description": "If true, refuse even when allow_plan_table_write is true because EXPLAIN PLAN writes PLAN_TABLE. Defaults false." },
                "allow_plan_table_write": { "type": "boolean", "description": "Default false. Must be true, with the active session at READ_WRITE, before EXPLAIN PLAN may write PLAN_TABLE on a primary database." }
            }),
            &["sql"],
        ))
        .with_output_schema(explain_plan_output_schema())
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_top_queries",
            ToolTier::FoundationLiveDb,
            "Read-only top-SQL ranked by elapsed/CPU/buffer-gets/disk-reads over the free live cursor cache (V$SQLSTATS); live calls may narrow by exact sql_id or bounded sql_text. Historical AWR requires the profile's explicit Diagnostics Pack license attestation and Oracle's active pack setting; without attestation the request returns POLICY_DENIED before database access. An attested profile may use Statspack when AWR is not active.",
        )
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "metric": { "type": "string", "enum": ["elapsed", "cpu", "buffer_gets", "disk_reads"], "description": "Ranking metric. Defaults to elapsed." },
                    "top_n": { "type": "integer", "minimum": 1, "maximum": 100, "description": "How many statements to return (1-100, default 20)." },
                    "historical": { "type": "boolean", "description": "If true, request historical diagnostics. Requires `profiles.diagnostics_pack_licensed = true` and Oracle pack activation for AWR; without an explicit attestation the server returns POLICY_DENIED. Defaults false (the free live cursor cache)." },
                    "min_pct_of_total": { "type": "integer", "minimum": 1, "maximum": 100, "description": "Live source only: keep only statements consuming at least this percent of the total selected metric (e.g. 5 for the 5%-of-total view)." }
                    ,"sql_id": { "type": "string", "pattern": "^[0-9a-z]{13}$", "description": "Live source only: exact SQL_ID filter." }
                    ,"sql_text": { "type": "string", "minLength": 1, "maxLength": 200, "description": "Live source only: case-insensitive SQL text substring filter." }
                }),
                &[timeout_seconds_prop()],
            ),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_plan_timeline",
            ToolTier::FoundationLiveDb,
            "Read-only historical optimizer plan and relative-cost timeline from AWR snapshots for one SQL ID. Requires `profiles.diagnostics_pack_licensed = true` and active Oracle Diagnostics Pack access; otherwise returns POLICY_DENIED before touching DBA_HIST_*.",
        )
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "sql_id": { "type": "string", "minLength": 13, "maxLength": 13, "description": "The 13-character Oracle SQL ID to inspect." },
                    "max_points": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "Maximum AWR snapshot observations to return (default 100, capped at 1000)." }
                }),
                &[timeout_seconds_prop()],
            ),
            &["sql_id"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "oracle_db_health",
            ToolTier::FoundationLiveDb,
            "Read-only DBA health-check suite. health_type='all' (default) or a comma list of subchecks (invalid_objects, unusable_indexes, tablespace_undo, sequence_ceiling, disabled_constraints, buffer_cache_hit_ratio). Pure V$/DBA_*/ALL_* reads; each subcheck degrades DBA_*->ALL_* and yields a structured skip on insufficient privilege rather than failing the suite.",
        )
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "health_type": { "type": "string", "description": "Either 'all' (default) or a comma-separated list of subcheck names: invalid_objects, unusable_indexes, tablespace_undo, sequence_ceiling, disabled_constraints, buffer_cache_hit_ratio. Unknown names are reported, not fatal." },
                    "check": { "type": "string", "description": "Compatibility alias for health_type." },
                    "checks": { "type": "string", "description": "Compatibility alias for health_type." }
                }),
                &[timeout_seconds_prop()],
            ),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "current_database",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_connection_info; returns connected=false with recovery hints when live connection metadata is unavailable.",
        )
        .with_input_schema(object_schema(json!({}), &[])),
    );

    registry.register(
        ToolDescriptor::new(
            "switch_database",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_switch_profile; pass a configured profile name as db or profile.",
        )
        .with_input_schema(object_schema(
            json!({
                "db": { "type": "string", "description": "Configured profile name. Alias for profile." },
                "profile": { "type": "string", "description": "Configured profile name from oracle_list_profiles." }
            }),
            &["db"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "enable_writes",
            ToolTier::FoundationStatic,
            "Compatibility alias for oracle_set_session_level with level=READ_WRITE; preview is still the default.",
        )
        .with_approval_action(ApprovalAction::SetSessionLevel)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "ttl_seconds": { "type": "integer", "minimum": 1, "maximum": 3600, "description": "Temporary READ_WRITE elevation window in seconds (default 900)." },
                    "execute": { "type": "boolean", "description": "Default false previews and returns a confirmation token. Set true with confirm to apply." },
                    "db": { "type": "string", "description": "Ignored compatibility argument from older clients; use switch_database/oracle_switch_profile to change profiles." },
                    "profile": { "type": "string", "description": "Ignored compatibility argument from older clients; use switch_database/oracle_switch_profile to change profiles." }
                }),
                &[confirm_trio("Confirmation token returned by preview. Required when execute=true raises the level.")],
            ),
            &[],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "disable_writes",
            ToolTier::FoundationStatic,
            "Compatibility alias for oracle_set_session_level action=drop; immediately returns the session to READ_ONLY.",
        )
        .with_approval_action(ApprovalAction::SetSessionLevel)
        .with_input_schema(object_schema(
            json!({
                "db": { "type": "string", "description": "Ignored compatibility argument from older clients." },
                "profile": { "type": "string", "description": "Ignored compatibility argument from older clients." }
            }),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "query",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_query.",
        )
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "sql": { "type": "string", "description": "A single read-only SELECT. Use :1, :2 ... for binds." },
                    "binds": { "type": "array", "description": "Positional bind values for :1, :2 ...", "items": {} },
                    "cursor": { "type": "string", "description": "Opaque pagination cursor from a prior truncated page (incremental fetch)." },
                    "streaming": { "type": "boolean", "description": "Deliver the result incrementally instead of one inline page. Over HTTP/SSE, scalar/self-contained rowsets emit one `event: row` frame per row; LOB, BFILE, and REF CURSOR values fall back to ordered cursor `event: chunk` frames. Mutually exclusive with export and as_of. Never affects the read-only classifier." },
                    "stream": { "type": "boolean", "description": "Legacy alias for streaming." },
                    "format": { "type": "string", "enum": ["json", "arrow"], "description": "Inline result format." },
                    "max_query_cost": { "type": "integer", "minimum": 1, "description": "Optional optimizer-cost ceiling for this read." },
                    "read_only_standby": { "type": "boolean", "description": "Refuse the PLAN_TABLE cost-estimation path on a standby." },
                    "allow_plan_table_write": { "type": "boolean", "description": "Opt in to guarded PLAN_TABLE cost estimation when the active level permits it." },
                    "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum rows in this page (default 200, hard cap 5000)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for max_rows for compatibility with older clients. Prefer max_rows." },
                    "max_result_bytes": { "type": "integer", "minimum": 1, "maximum": 26214400, "description": "Maximum compact JSON bytes across row objects in this page; excludes columns, pagination metadata, and the outer MCP envelope." },
                    "max_col_width": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Compatibility text cap for ordinary text/raw columns." },
                    "max_lob_chars": { "type": "integer", "minimum": 1, "maximum": 1000000, "description": "Maximum CLOB characters to inline per cell." },
                    "max_blob_bytes": { "type": "integer", "minimum": 1, "maximum": 5242880, "description": "Maximum BLOB bytes to inline per cell as base64." },
                    "deep_decode": { "type": "boolean", "description": "Opt into larger capped ARRAY/JSON/VECTOR structured decode limits. Default false keeps safe caps." },
                    "max_structured_rows": { "type": "integer", "minimum": 1, "maximum": 10000, "description": "Maximum direct entries decoded from one structured ARRAY/JSON node. Values above the safe default require deep_decode=true." },
                    "max_structured_cells": { "type": "integer", "minimum": 1, "maximum": 100000, "description": "Maximum structured value nodes decoded from one structured cell. Values above the safe default require deep_decode=true." },
                    "max_structured_bytes": { "type": "integer", "minimum": 1, "maximum": 5242880, "description": "Maximum compact JSON bytes decoded from one structured node. Values above the safe default require deep_decode=true." },
                    "max_structured_depth": { "type": "integer", "minimum": 1, "maximum": 32, "description": "Maximum ARRAY/JSON recursion depth decoded inside one structured cell. Values above the safe default require deep_decode=true." },
                    "numbers_as_float": { "type": "boolean", "description": "Emit numeric values as JSON numbers where possible." },
                    "export": { "type": "boolean", "description": "When true, materialize the bounded full result as an oracle-export://{id} resource and return a resource_link instead of inlining rows. The resource is bound to the originating principal and exact scope grant." },
                    "export_to_resource": { "type": "boolean", "description": "Legacy alias for export." },
                    "export_format": { "type": "string", "enum": ["csv", "json"], "description": "Export serialization when export=true: csv (default) or json." },
                    "as_of": { "type": "object", "description": "Structured flashback read target: set scn or timestamp.", "properties": { "scn": { "type": "integer", "minimum": 1 }, "timestamp": { "type": "string" } }, "additionalProperties": false }
                }),
                &[timeout_seconds_prop()],
            ),
            &["sql"],
        ))
        .with_output_schema(query_output_schema()),
    );

    registry.register(
        ToolDescriptor::new(
            "preview_sql",
            ToolTier::FoundationStatic,
            "Compatibility alias for oracle_preview_sql.",
        )
        .with_approval_action(ApprovalAction::ExecuteStatement)
        .with_input_schema(object_schema(preview_sql_properties(), &["sql"])),
    );

    registry.register(
        ToolDescriptor::new(
            "execute_approved",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_execute, including explicit scoped_grant selection. Visibility grants no authority. Token-only calls work for five minutes in the same server process and DML rolls back unless commit=true is explicit, except that non-transactional effects such as sequence NEXTVAL persist after rollback.",
        )
        .with_approval_action(ApprovalAction::ExecuteStatement)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "token": { "type": "string", "description": "Confirmation token from preview_sql.execute_confirmation.confirm." },
                    "confirm": { "type": "string", "description": "Alias for token." },
                    "confirmation_token": { "type": "string", "description": "Alias for token." },
                    "sql": { "type": "string", "description": "Optional SQL statement. If omitted, the token must still be cached from preview_sql in this server process." },
                    "binds": { "type": "array", "items": {}, "description": "Exact positional bind values supplied to preview_sql." },
                    "commit": { "type": "boolean", "description": "Default false rolls back transactional DML, but non-transactional effects such as sequence NEXTVAL persist and still require the preview grant. Set true only when the grant represents deliberate commit intent; DDL/Admin statements require true." },
                    "save_output": { "type": "string", "description": "Unsupported in the generic core. Use capture_dbms_output=true and read dbms_output.lines instead." },
                    "scoped_grant": { "type": "string", "description": "Explicit signed scoped-grant reference, forwarded to oracle_execute without a session-level fallback." }
                }),
                &[
                    timeout_seconds_prop(),
                    dbms_output_props("Default false. When true, returns bounded DBMS_OUTPUT lines. Caller PL/SQL must use literal/bind-only SYS.DBMS_OUTPUT.PUT_LINE statements."),
                ],
            ),
            &["token"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "compile_object",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_compile_object.",
        )
        .with_approval_action(ApprovalAction::CompileObject)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "object_type": { "type": "string", "enum": oraclemcp_db::compile_object_types(), "description": "Oracle object type to compile; VIEW supports validation only." },
                    "owner": { "type": "string", "description": "Optional schema owner. Defaults to current schema." },
                    "name": { "type": "string", "description": "Required object name. May be OWNER.NAME." },
                    "object_name": { "type": "string", "description": "Runtime compatibility alias for name; schema clients should supply name." },
                    "plscope": { "type": "boolean", "description": "Apply PL/Scope identifier and statement collection to this PL/SQL unit only. Invalid for VIEW. Default false." },
                    "warnings": { "type": "boolean", "description": "Apply PLSQL_WARNINGS='ENABLE:ALL' to this PL/SQL unit only. Invalid for VIEW. Default false." },
                    "enable_warnings": { "type": "boolean", "description": "Alias for warnings." },
                    "execute": { "type": "boolean", "description": "Default false previews only. Set true with confirm to compile." }
                }),
                &[
                    confirm_trio("Confirmation token returned by preview. Required when execute=true."),
                    timeout_seconds_prop(),
                ],
            ),
            &["object_type", "name"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "compile_with_warnings",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_compile_object with warnings=true. PL/SQL units only; VIEW is invalid.",
        )
        .with_approval_action(ApprovalAction::CompileObject)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "object_type": { "type": "string", "enum": oraclemcp_db::compile_object_types(), "description": "Oracle object type to compile; VIEW supports validation only." },
                    "owner": { "type": "string", "description": "Optional schema owner. Defaults to current schema." },
                    "name": { "type": "string", "description": "Required object name. May be OWNER.NAME." },
                    "object_name": { "type": "string", "description": "Runtime compatibility alias for name; schema clients should supply name." },
                    "plscope": { "type": "boolean", "description": "Apply PL/Scope identifier and statement collection to this PL/SQL unit only. Invalid for VIEW. Default false." },
                    "execute": { "type": "boolean", "description": "Default false previews only. Set true with confirm to compile." }
                }),
                &[
                    confirm_trio("Confirmation token returned by preview. Required when execute=true."),
                    timeout_seconds_prop(),
                ],
            ),
            &["object_type", "name"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "create_or_replace",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_create_or_replace.",
        )
        .with_approval_action(ApprovalAction::CreateOrReplace)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "source_code": { "type": "string", "description": "Required full CREATE OR REPLACE statement." },
                    "sql": { "type": "string", "description": "Alias for source_code." },
                    "ddl": { "type": "string", "description": "Alias for source_code." },
                    "execute": { "type": "boolean", "description": "Default false previews only. Set true with confirm to apply." },
                    "include_errors": { "type": "boolean", "description": "After execute, include current compile errors for the detected object when possible. Default true." }
                }),
                &[
                    confirm_trio("Confirmation token returned by preview. Required when execute=true."),
                    timeout_seconds_prop(),
                ],
            ),
            &["source_code"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "patch_package",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_patch_source; defaults object_type to PACKAGE BODY when omitted.",
        )
        .with_approval_action(ApprovalAction::PatchSource)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "owner": { "type": "string", "description": "Optional schema owner. Defaults to current schema." },
                    "name": { "type": "string", "description": "Required package name. May be OWNER.NAME." },
                    "object_name": { "type": "string", "description": "Runtime compatibility alias for name; schema clients should supply name." },
                    "object_type": { "type": "string", "enum": oraclemcp_db::patch_source_object_types(), "description": "Optional source type override. Defaults to PACKAGE BODY." },
                    "old_text": { "type": "string", "description": "Exact non-empty text to replace. It must match the current source exactly once." },
                    "search_text": { "type": "string", "description": "Alias for old_text." },
                    "new_text": { "type": "string", "description": "Replacement text. May be empty to delete the matched text." },
                    "replacement": { "type": "string", "description": "Alias for new_text." },
                    "max_chars": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Maximum source characters to fetch before patching (default 1000000)." },
                    "execute": { "type": "boolean", "description": "Default false previews only. Set true with confirm to apply." },
                    "include_errors": { "type": "boolean", "description": "After execute, include current compile errors for the patched object when possible. Default true." }
                }),
                &[
                    confirm_trio("Confirmation token returned by preview. Required when execute=true."),
                    timeout_seconds_prop(),
                ],
            ),
            &["name", "old_text", "new_text"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "patch_view",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_patch_source; defaults object_type to VIEW when omitted.",
        )
        .with_approval_action(ApprovalAction::PatchSource)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "owner": { "type": "string", "description": "Optional schema owner. Defaults to current schema." },
                    "name": { "type": "string", "description": "Required view name. May be OWNER.NAME." },
                    "object_name": { "type": "string", "description": "Runtime compatibility alias for name; schema clients should supply name." },
                    "old_text": { "type": "string", "description": "Exact non-empty text to replace. It must match the current view DDL exactly once." },
                    "search_text": { "type": "string", "description": "Alias for old_text." },
                    "new_text": { "type": "string", "description": "Replacement text. May be empty to delete the matched text." },
                    "replacement": { "type": "string", "description": "Alias for new_text." },
                    "max_chars": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Accepted for symmetry with source patching." },
                    "execute": { "type": "boolean", "description": "Default false previews only. Set true with confirm to apply." },
                    "include_errors": { "type": "boolean", "description": "After execute, include current compile errors for the patched view when possible. Default true." }
                }),
                &[
                    confirm_trio("Confirmation token returned by preview. Required when execute=true."),
                    timeout_seconds_prop(),
                ],
            ),
            &["name", "old_text", "new_text"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "read_patch_preview",
            ToolTier::FoundationStatic,
            "Compatibility helper for reading the last in-memory source patch preview returned by oracle_patch_source, patch_package, or patch_view.",
        )
        .with_input_schema(object_schema(
            json!({
                "name": { "type": "string", "description": "Optional object name to inspect. If omitted, lists remembered patch previews for the active profile." },
                "object_name": { "type": "string", "description": "Alias for name." },
                "max_chars": { "type": "integer", "minimum": 1, "maximum": 10000000, "description": "Maximum DDL preview characters to return for one object (default 100000)." }
            }),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "deploy_ddl",
            ToolTier::FoundationLiveDb,
            "Compatibility wrapper for one DDL statement. Preview is the default; execution reuses the same DDL profile gate and confirmation as oracle_execute/oracle_create_or_replace.",
        )
        .with_approval_action(ApprovalAction::ExecuteStatement)
        .with_input_schema(object_schema(
            props_with(
                json!({
                    "name": { "type": "string", "description": "Optional deployment tag returned in the response." },
                    "ddl": { "type": "string", "description": "One DDL statement. CREATE OR REPLACE uses the structured create_or_replace path." },
                    "sql": { "type": "string", "description": "Alias for ddl." },
                    "source_code": { "type": "string", "description": "Alias for ddl." },
                    "execute": { "type": "boolean", "description": "Default false previews only. Set true with confirm to apply." },
                    "wait_seconds": { "type": "integer", "minimum": 0, "maximum": 3600, "description": "Accepted for compatibility and returned in the response; generic core executes synchronously." },
                    "include_errors": { "type": "boolean", "description": "For CREATE OR REPLACE, include current compile errors for the detected object after execute. Default true." }
                }),
                &[
                    confirm_trio("Confirmation token returned by preview. Required when execute=true."),
                    timeout_seconds_prop(),
                ],
            ),
            &["ddl"],
        ))
        .destructive(),
    );

    registry.register(
        ToolDescriptor::new(
            "list_objects",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_schema_inspect.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner; omit for current schema, or use * for all accessible schemas." },
                "object_type": { "type": "string", "enum": oraclemcp_db::catalog_object_types(), "description": "Optional exact object type filter." },
                "name_like": { "type": "string", "description": "Optional SQL LIKE pattern for object_name." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum objects to return." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for limit." }
            }),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "list_schemas",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_list_schemas.",
        )
        .with_input_schema(object_schema(
            json!({
                "name_like": { "type": "string", "description": "Optional SQL LIKE pattern for schema names." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Maximum schemas to return." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 5000, "description": "Alias for max_rows." }
            }),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "get_schema",
            ToolTier::FoundationLiveDb,
            "Compact schema orientation alias. With no object_type it lists TABLE, VIEW, and PACKAGE objects only; a bounded truncated page carries an opaque cursor.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner; omit for current schema, or use * for all accessible schemas." },
                "object_type": { "type": "string", "enum": oraclemcp_db::catalog_object_types(), "description": "Optional exact object type filter. Supplying it overrides the compact TABLE/VIEW/PACKAGE default projection." },
                "name_like": { "type": "string", "description": "Optional SQL LIKE pattern for object_name." },
                "limit": { "type": "integer", "minimum": 1, "maximum": 250, "description": "Maximum objects to return (default 100, hard cap 250)." },
                "max_rows": { "type": "integer", "minimum": 1, "maximum": 250, "description": "Alias for limit." },
                "cursor": { "type": "string", "description": "Opaque continuation cursor returned by a truncated get_schema page." }
            }),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "describe_table",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_describe; returns columns and constraints.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner; defaults to current schema." },
                "table_name": { "type": "string", "description": "Table or view name. May be OWNER.TABLE." },
                "table": { "type": "string", "description": "Alias for table_name." },
                "name": { "type": "string", "description": "Alias for table_name." },
                "max_rows": { "type": "integer", "minimum": 1, "description": "Maximum columns and constraints returned." },
                "limit": { "type": "integer", "minimum": 1, "description": "Alias for max_rows." }
            }),
            &["table_name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "describe_index",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_describe_index.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner; defaults to current schema." },
                "index_name": { "type": "string", "description": "Index name. May be OWNER.INDEX_NAME." },
                "name": { "type": "string", "description": "Alias for index_name." }
            }),
            &["index_name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "describe_trigger",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_describe_trigger.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner; defaults to current schema." },
                "trigger_name": { "type": "string", "description": "Trigger name. May be OWNER.TRIGGER_NAME." },
                "name": { "type": "string", "description": "Alias for trigger_name." }
            }),
            &["trigger_name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "describe_view",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_describe_view.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner; defaults to current schema." },
                "view_name": { "type": "string", "description": "View name. May be OWNER.VIEW_NAME." },
                "name": { "type": "string", "description": "Alias for view_name." }
            }),
            &["view_name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "get_ddl",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_get_ddl; long DDL is explicitly marked partial rather than silently truncated.",
        )
        .with_input_schema(object_schema(
            json!({
                "object_type": { "type": "string", "enum": oraclemcp_db::ddl_object_types(), "description": "Allowlisted Oracle type for DBMS_METADATA.GET_DDL." },
                "owner": { "type": "string", "description": "Optional schema owner; defaults to current schema." },
                "object_name": { "type": "string", "description": "Object name. May be OWNER.NAME." },
                "name": { "type": "string", "description": "Alias for object_name." }
            }),
            &["object_type", "object_name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "get_object_source",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_get_source. Omit object_type to return every visible source variant for the object name.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner; defaults to current schema." },
                "object_name": { "type": "string", "description": "Object name. May be OWNER.NAME." },
                "name": { "type": "string", "description": "Alias for object_name." },
                "object_type": { "type": "string", "enum": oraclemcp_db::source_object_types(), "description": "Optional source type, including VIEW. When omitted, all visible source types for this name are returned." },
                "max_chars": { "type": "integer", "minimum": 1, "description": "Maximum source characters to return." }
            }),
            &["object_name"],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "get_errors",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_compile_errors.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner; defaults to current schema." },
                "object_name": { "type": "string", "description": "Optional object name. May be OWNER.NAME." },
                "name": { "type": "string", "description": "Alias for object_name." },
                "max_rows": { "type": "integer", "minimum": 1, "description": "Maximum compiler diagnostics returned." },
                "limit": { "type": "integer", "minimum": 1, "description": "Alias for max_rows." }
            }),
            &[],
        )),
    );

    registry.register(
        ToolDescriptor::new(
            "get_clob",
            ToolTier::FoundationLiveDb,
            "Compatibility alias for oracle_read_clob.",
        )
        .with_input_schema(object_schema(
            json!({
                "owner": { "type": "string", "description": "Optional schema owner; defaults to current schema." },
                "table": { "type": "string", "description": "Table or view name. May be OWNER.TABLE." },
                "table_name": { "type": "string", "description": "Alias for table." },
                "clob_col": { "type": "string", "description": "CLOB/NCLOB/text column name." },
                "clob_column": { "type": "string", "description": "Alias for clob_col." },
                "pk_col": { "type": "string", "description": "Key column name." },
                "pk_column": { "type": "string", "description": "Alias for pk_col." },
                "pk_val": { "type": "string", "description": "Key value bound as :1." },
                "pk_value": { "type": "string", "description": "Alias for pk_val." },
                "max_chars": { "type": "integer", "minimum": 1, "description": "Maximum characters to return." }
            }),
            &["table", "clob_col", "pk_col", "pk_val"],
        )),
    );

    #[cfg(feature = "plsql-intelligence")]
    crate::plsql_tools::register_tools(&mut registry);

    for tool in &mut registry.tools {
        if let Some(schema) = tool.input_schema.as_mut() {
            canonicalize_argument_schema(&tool.name, schema);
        }
        if advertises_confirmation_preview(tool) {
            let always_preview = matches!(tool.name.as_str(), "oracle_preview_sql" | "preview_sql");
            tool.output_schema = Some(confirmation_preview_output_schema(always_preview));
        }
    }

    registry
}

/// Assemble the `oracle_capabilities` report for this build. `built_with_live_db`
/// reflects whether the Oracle driver is compiled in, not whether a database is
/// currently reachable; `http` reflects whether the
/// Streamable HTTP transport is exposed by `serve`. The engine tier reflects the
/// `plsql-intelligence` feature, included in default builds and omitted by
/// `--no-default-features`.
pub fn capabilities(
    version: impl Into<String>,
    built_with_live_db: bool,
    http: bool,
) -> CapabilitiesReport {
    let registry = tool_registry();
    CapabilitiesReport::new(
        version,
        registry.tools,
        OperatingLevel::ReadOnly,
        FeatureTiers {
            live_db: built_with_live_db,
            engine: cfg!(feature = "plsql-intelligence"),
            http_transport: http,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_minting_tool_maps_to_action_kind() {
        let registry = tool_registry();
        let mut covered = 0;
        for tool in &registry.tools {
            let properties = tool
                .input_schema
                .as_ref()
                .and_then(|schema| schema.get("properties"))
                .and_then(Value::as_object);
            let consumes_confirmation =
                properties.is_some_and(|properties| properties.contains_key("confirm"));
            if advertises_confirmation_preview(tool) || consumes_confirmation {
                let action = tool
                    .approval_action
                    .expect("confirmation tool lacks server approval policy");
                assert_eq!(approval_action(&tool.name), Some(action), "{}", tool.name);
                for level in [
                    OperatingLevel::ReadWrite,
                    OperatingLevel::Ddl,
                    OperatingLevel::Admin,
                ] {
                    let required = oraclemcp_guard::impact_binding::DecisiveFieldMatrixV1::required(
                        &action.resolve(level, 60),
                        oraclemcp_guard::impact_binding::DecisiveMatrixContext {
                            dml_rows_supported: true,
                            has_ddl_event: true,
                            ..Default::default()
                        },
                    );
                    assert!(
                        required
                            .contains(&oraclemcp_guard::impact_binding::DecisiveField::Envelope)
                    );
                }
                covered += 1;
            }
        }
        assert!(covered > 0, "registry must contain approval tools");
    }

    #[test]
    fn object_type_properties_are_enums_from_runtime_constants() {
        let registry = tool_registry();
        for tool in &registry.tools {
            let Some(property) = tool
                .input_schema
                .as_ref()
                .and_then(|schema| schema.pointer("/properties/object_type"))
            else {
                continue;
            };
            let canonical = match tool.name.as_str() {
                "get_ddl" => "oracle_get_ddl",
                "get_object_source" => "oracle_get_source",
                "compile_object" | "compile_with_warnings" => "oracle_compile_object",
                "patch_package" | "patch_view" | "read_patch_preview" => "oracle_patch_source",
                "list_objects" | "get_schema" => "oracle_schema_inspect",
                other => other,
            };
            let allowed = match canonical {
                "oracle_schema_inspect" | "oracle_search_objects" => {
                    oraclemcp_db::catalog_object_types()
                }
                "oracle_get_ddl" => oraclemcp_db::ddl_object_types(),
                "oracle_get_source" => oraclemcp_db::source_object_types(),
                "oracle_search_source" => oraclemcp_db::source_search_object_types(),
                "oracle_compile_object" => oraclemcp_db::compile_object_types(),
                "oracle_patch_source" => oraclemcp_db::patch_source_object_types(),
                other => panic!(
                    "{tool_name} advertises an unsupported object_type field",
                    tool_name = other
                ),
            };
            assert_eq!(property["type"], "string", "{} object_type type", tool.name);
            assert_eq!(
                property["enum"],
                json!(allowed),
                "{} object_type enum must come from its runtime allowlist",
                tool.name
            );
        }
    }

    #[test]
    fn search_objects_advertises_object_types_array() {
        let schema = tool_registry()
            .tools
            .into_iter()
            .find(|tool| tool.name == "oracle_search_objects")
            .expect("search tool is registered")
            .input_schema
            .expect("search tool advertises a schema");
        let property = &schema["properties"]["object_types"];
        assert_eq!(property["type"], "array");
        assert_eq!(property["items"]["type"], "string");
        assert_eq!(
            property["items"]["enum"],
            json!(oraclemcp_db::catalog_object_types())
        );
        assert!(property["uniqueItems"].as_bool().unwrap_or(false));
        assert_eq!(property["minItems"], 1);
    }

    #[test]
    fn registry_lists_exactly_the_registered_tools() {
        let registry = tool_registry();
        let expected = tool_names();
        assert_eq!(registry.len(), expected.len(), "exact tool surface");
        let names: Vec<&str> = registry.tools.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, expected);
        let destructive: Vec<&str> = registry
            .tools
            .iter()
            .filter(|t| t.destructive)
            .map(|t| t.name.as_str())
            .collect();
        assert_eq!(
            destructive,
            vec![
                "oracle_set_session_level",
                "oracle_request_grant",
                "oracle_execute",
                "oracle_checkpoint",
                "oracle_undo_to",
                "oracle_preview_dml",
                "oracle_compile_object",
                "oracle_create_or_replace",
                "oracle_patch_source",
                "oracle_change_request",
                "oracle_explain_plan",
                "enable_writes",
                "execute_approved",
                "compile_object",
                "compile_with_warnings",
                "create_or_replace",
                "patch_package",
                "patch_view",
                "deploy_ddl"
            ],
            "only guarded session elevation/execution/diagnostic-write/deploy/compile tools are destructive"
        );
        // oracle_capabilities is NOT in the registry (the server adds it to
        // tools/list itself).
        assert!(
            !names.contains(&oraclemcp_core::CAPABILITIES_TOOL),
            "oracle_capabilities is server-answered, never registered"
        );
    }

    #[test]
    fn annotations_follow_the_destructive_classification() {
        for tool in tool_registry().tools {
            assert!(!tool.title.is_empty(), "{} has an MCP title", tool.name);
            assert_eq!(
                tool.annotations.read_only_hint, !tool.destructive,
                "{} readOnlyHint mirrors destructive=false",
                tool.name
            );
            assert_eq!(
                tool.annotations.destructive_hint, tool.destructive,
                "{} destructiveHint mirrors destructive=true",
                tool.name
            );
            assert_eq!(
                tool.annotations.idempotent_hint, !tool.destructive,
                "{} idempotentHint is conservative for destructive tools",
                tool.name
            );
            assert!(
                !tool.annotations.open_world_hint,
                "{} never opts into open-world behavior",
                tool.name
            );
        }
    }

    #[test]
    fn alias_targets_cover_every_alias_and_match_dispatch_routing() {
        let registry = tool_registry();
        for tool in &registry.tools {
            if tool.name.starts_with(CANONICAL_TOOL_PREFIX) {
                assert!(
                    alias_target(&tool.name).is_none(),
                    "{} is canonical and must not carry an alias target",
                    tool.name
                );
                continue;
            }
            let target = alias_target(&tool.name)
                .unwrap_or_else(|| panic!("compatibility alias {} has no target", tool.name));
            assert!(
                registry.tools.iter().any(|candidate| {
                    candidate.name == target && candidate.name.starts_with(CANONICAL_TOOL_PREFIX)
                }),
                "alias {} target {} must be a registered canonical tool",
                tool.name,
                target
            );
            // Plain renames must agree with dispatch routing. The three
            // wrappers route to themselves in dispatch (they have their own
            // arms) and declare the guarded path they extend here.
            let routed = crate::dispatch::tool_routing::canonical_tool_name(&tool.name);
            if routed != tool.name {
                assert_eq!(routed, target, "alias {} routing drift", tool.name);
            }
        }
    }

    #[test]
    fn query_and_explain_plan_declare_truthful_output_schemas() {
        let registry = tool_registry();
        let tool = |name: &str| {
            registry
                .tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap_or_else(|| panic!("{name} registered"))
        };

        for name in ["oracle_query", "query"] {
            let schema = tool(name)
                .output_schema
                .as_ref()
                .unwrap_or_else(|| panic!("{name} declares output_schema"));
            assert_eq!(schema["type"], json!("object"), "{name}");
            // The inline page and the E3 export arm share one output schema:
            // columns + row_count are always present; rows/truncated/total_bytes
            // are the inline-page fields, and export/resource_link/inlined are
            // the export-arm fields (additionalProperties=true admits both).
            assert_eq!(
                schema["required"],
                json!(["columns", "row_count"]),
                "{name}"
            );
            for field in [
                "rows",
                "truncated",
                "total_bytes",
                "mask_certificate",
                "export",
                "resource_link",
            ] {
                assert!(
                    schema["properties"].get(field).is_some(),
                    "{name} documents the {field} output field"
                );
            }
            assert_eq!(
                schema["properties"]["rows"]["items"]["additionalProperties"]["oneOf"][0]["type"],
                json!("string"),
                "{name} keeps string cells first so Oracle NUMBER is lossless by default"
            );
            assert!(
                schema["properties"]["rows"]["description"]
                    .as_str()
                    .is_some_and(|description| description.contains("NUMBER")),
                "{name} documents NUMBER-as-string output"
            );
        }

        let explain = tool("oracle_explain_plan")
            .output_schema
            .as_ref()
            .expect("oracle_explain_plan declares output_schema");
        assert_eq!(explain["properties"]["plan"]["type"], json!("array"));
        assert_eq!(
            explain["properties"]["diagnostic_write"]["properties"]["required_level"]["enum"],
            json!(["READ_WRITE"])
        );
        assert_eq!(
            explain["properties"]["diagnostic_write"]["properties"]["statement_id"]["pattern"],
            json!("^OMCP_[A-Z0-9]{24}$")
        );
        assert!(
            explain["properties"]["diagnostic_write"]["required"]
                .as_array()
                .expect("diagnostic write required fields")
                .iter()
                .any(|field| field == "rolled_back")
        );
        assert!(
            tool("oracle_execute").output_schema.is_none(),
            "oracle_execute must not inherit the explain-plan output schema"
        );

        let diff = tool("oracle_diff")
            .output_schema
            .as_ref()
            .expect("oracle_diff declares output_schema");
        assert_eq!(
            diff["required"],
            json!([
                "columns",
                "keyed",
                "key_columns",
                "added",
                "removed",
                "changed",
                "row_count_a",
                "row_count_b",
                "truncated"
            ])
        );
        assert_eq!(diff["properties"]["changed"]["type"], json!("array"));
        assert!(diff["properties"].get("mask_certificates").is_some());
        assert_eq!(
            diff["properties"]["changed"]["items"]["required"],
            json!(["key", "before", "after"])
        );
    }

    #[test]
    fn connection_tools_advertise_effective_access_separately_from_database_state() {
        let registry = tool_registry();
        for name in ["oracle_connection_info", "oracle_switch_profile"] {
            let tool = registry
                .tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap_or_else(|| panic!("{name} registered"));
            let schema = tool
                .output_schema
                .as_ref()
                .unwrap_or_else(|| panic!("{name} declares output_schema"));
            assert_eq!(
                schema["properties"]["effective_access"]["type"],
                json!("object")
            );
            assert_eq!(
                schema["properties"]["effective_access"]["required"],
                json!([
                    "operating_level",
                    "max_level",
                    "protected",
                    "writes_permitted_now"
                ])
            );
            assert_eq!(
                schema["properties"]["connection"]["properties"]["database_state"]["properties"]["open_mode"]
                    ["type"],
                json!(["string", "null"])
            );
            assert!(tool.summary.contains("not granted access"));
        }
    }

    #[test]
    fn every_tool_advertises_an_input_schema() {
        let top_level_keywords_rejected_by_function_adapters =
            ["oneOf", "anyOf", "allOf", "enum", "not"];
        for tool in tool_registry().tools {
            let schema = tool
                .input_schema
                .unwrap_or_else(|| panic!("{} must advertise an input schema", tool.name));
            assert_eq!(schema["type"], json!("object"), "{}", tool.name);
            for keyword in top_level_keywords_rejected_by_function_adapters {
                assert!(
                    schema.get(keyword).is_none(),
                    "{} schema must not advertise top-level {keyword}; keep MCP tool parameters function-adapter compatible",
                    tool.name
                );
            }
            assert!(
                schema.get("required").is_some(),
                "{} schema declares required args",
                tool.name
            );
        }
    }

    #[test]
    fn schemas_advertise_only_canonical_argument_names() {
        for tool in tool_registry().tools {
            let schema = tool.input_schema.as_ref().expect("schema");
            let properties = schema["properties"].as_object().expect("properties");
            for alias in crate::dispatch::args::aliases_for(&tool.name) {
                assert!(
                    !properties.contains_key(alias.alias),
                    "{} advertises deprecated {} as canonical",
                    tool.name,
                    alias.alias
                );
                if properties.contains_key(alias.canonical) {
                    let notes = schema["x-deprecated-aliases"]
                        .as_array()
                        .expect("declared aliases");
                    assert_eq!(
                        notes
                            .iter()
                            .filter(|note| note["argument"] == alias.alias)
                            .collect::<Vec<_>>(),
                        vec![&json!(alias.deprecation())],
                        "{} {}",
                        tool.name,
                        alias.alias
                    );
                }
                assert!(
                    !schema["required"]
                        .as_array()
                        .expect("required")
                        .iter()
                        .any(|field| field == alias.alias)
                );
            }
        }
    }

    fn declares_argument_alias(schema: &Value, alias: &str, canonical: &str) -> bool {
        schema["x-deprecated-aliases"]
            .as_array()
            .is_some_and(|notes| {
                notes.iter().any(|note| {
                    note["argument"] == alias
                        && note["canonical"] == canonical
                        && note["removal"] == "0.14.0"
                })
            })
    }

    #[test]
    fn alias_backed_required_arguments_are_required_by_json_schema() {
        const REQUIRED: &[(&str, &[&str])] = &[
            ("oracle_compile_object", &["object_type", "name"]),
            ("oracle_create_or_replace", &["source_code"]),
            (
                "oracle_patch_source",
                &["object_type", "name", "old_text", "new_text"],
            ),
            ("oracle_switch_profile", &["profile"]),
            ("oracle_set_session_level", &["level"]),
            ("oracle_semantic_search", &["over", "query_vector"]),
            ("oracle_diff", &["sql", "scn_a", "scn_b"]),
            ("oracle_plscope_inspect", &["name"]),
            ("switch_database", &["db"]),
            ("execute_approved", &["token"]),
            ("deploy_ddl", &["ddl"]),
            ("oracle_describe", &["table"]),
            ("oracle_describe_index", &["name"]),
            ("oracle_describe_trigger", &["name"]),
            ("oracle_describe_view", &["name"]),
            ("oracle_get_ddl", &["name"]),
            ("oracle_get_source", &["name"]),
            ("oracle_sample_rows", &["table"]),
            (
                "oracle_read_clob",
                &["table", "clob_column", "pk_column", "pk_value"],
            ),
            ("compile_object", &["object_type", "name"]),
            ("compile_with_warnings", &["object_type", "name"]),
            ("create_or_replace", &["source_code"]),
            ("patch_package", &["name", "old_text", "new_text"]),
            ("patch_view", &["name", "old_text", "new_text"]),
            ("describe_table", &["table_name"]),
            ("describe_index", &["index_name"]),
            ("describe_trigger", &["trigger_name"]),
            ("describe_view", &["view_name"]),
            ("get_ddl", &["object_type", "object_name"]),
            ("get_object_source", &["object_name"]),
            ("get_clob", &["table", "clob_col", "pk_col", "pk_val"]),
        ];

        let registry = tool_registry();
        for (name, required_alias_fields) in REQUIRED {
            let descriptor = registry
                .tools
                .iter()
                .find(|tool| tool.name == *name)
                .unwrap_or_else(|| panic!("{name} is registered"));
            let schema = descriptor
                .input_schema
                .as_ref()
                .unwrap_or_else(|| panic!("{name} publishes an input schema"));
            let declared = schema["required"]
                .as_array()
                .unwrap_or_else(|| panic!("{name} has a required array"));
            for field in *required_alias_fields {
                let canonical = crate::dispatch::args::aliases_for(name)
                    .find(|alias| alias.alias == *field)
                    .map_or(*field, |alias| alias.canonical);
                assert!(
                    declared.iter().any(|entry| entry == canonical),
                    "{name} must declare canonical alias-backed field {field} as required"
                );
            }
            let validator = jsonschema::validator_for(schema)
                .unwrap_or_else(|error| panic!("{name} schema is valid JSON Schema: {error}"));
            assert!(
                !validator.is_valid(&json!({})),
                "{} schema must reject an empty arguments object",
                name
            );
        }
    }

    #[test]
    fn row_capped_read_tools_advertise_limit_aliases() {
        let registry = tool_registry();
        for name in ["oracle_sample_rows", "oracle_search_source"] {
            let tool = registry
                .tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap_or_else(|| panic!("{name} must be registered"));
            let schema = tool
                .input_schema
                .as_ref()
                .unwrap_or_else(|| panic!("{name} must advertise an input schema"));
            let properties = schema
                .get("properties")
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("{name} must advertise object properties"));
            assert!(properties.contains_key("max_rows"), "{name}");
            assert!(
                !properties.contains_key("limit")
                    && declares_argument_alias(schema, "limit", "max_rows"),
                "{name} must advertise the accepted limit alias"
            );
        }
    }

    #[test]
    fn switch_profile_schema_requires_one_advertised_spelling() {
        let registry = tool_registry();
        let tool = registry
            .tools
            .iter()
            .find(|tool| tool.name == "oracle_switch_profile")
            .expect("oracle_switch_profile must be registered");
        let schema = tool
            .input_schema
            .as_ref()
            .expect("oracle_switch_profile must advertise an input schema");
        let properties = schema
            .get("properties")
            .and_then(Value::as_object)
            .expect("oracle_switch_profile must advertise object properties");
        assert!(properties.contains_key("profile"));
        assert!(!properties.contains_key("db"));
        assert!(declares_argument_alias(schema, "db", "profile"));
        let required = schema
            .get("required")
            .and_then(Value::as_array)
            .expect("oracle_switch_profile schema must declare required args");
        assert_eq!(required, &[json!("profile")]);
        let validator = jsonschema::validator_for(schema).expect("valid switch profile schema");
        assert!(
            !validator.is_valid(&json!({})),
            "an empty profile switch is invalid"
        );
        assert!(validator.is_valid(&json!({"profile": "free23"})));
    }

    #[test]
    fn compatibility_schemas_reject_empty_calls_and_accept_canonical_fields() {
        let registry = tool_registry();
        let valid_calls = [
            ("switch_database", json!({"profile": "free23"})),
            (
                "oracle_plscope_inspect",
                json!({"name": "W4O_W40000ABCDEF"}),
            ),
            ("oracle_set_session_level", json!({"level": "READ_WRITE"})),
            (
                "oracle_semantic_search",
                json!({
                    "over": {"table": "W4O_W40000ABCDEF", "column": "VEC"},
                    "query_vector": [1.0]
                }),
            ),
            (
                "oracle_diff",
                json!({
                    "sql": "SELECT 1 FROM dual", "scn_a": 1, "scn_b": 1
                }),
            ),
            ("execute_approved", json!({"token": "synthetic-token"})),
            ("deploy_ddl", json!({"ddl": "CREATE TABLE T (ID NUMBER)"})),
        ];
        for (name, valid_alias_call) in valid_calls {
            let schema = registry
                .tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap_or_else(|| panic!("{name} must be registered"))
                .input_schema
                .as_ref()
                .unwrap_or_else(|| panic!("{name} must advertise an input schema"));
            let validator = jsonschema::validator_for(schema)
                .unwrap_or_else(|error| panic!("{name} schema is valid: {error}"));
            assert!(!validator.is_valid(&json!({})), "{name} must reject {{}}");
            assert!(
                validator.is_valid(&valid_alias_call),
                "{name} schema must admit {valid_alias_call}"
            );
        }
    }

    #[test]
    fn confirmation_tools_advertise_all_accepted_token_spellings() {
        let registry = tool_registry();
        for name in [
            "oracle_set_session_level",
            "oracle_execute",
            "oracle_compile_object",
            "oracle_create_or_replace",
            "enable_writes",
            "execute_approved",
            "compile_object",
            "compile_with_warnings",
            "create_or_replace",
            "deploy_ddl",
        ] {
            let tool = registry
                .tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap_or_else(|| panic!("{name} must be registered"));
            let schema = tool
                .input_schema
                .as_ref()
                .unwrap_or_else(|| panic!("{name} must advertise an input schema"));
            let properties = schema
                .get("properties")
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("{name} must advertise object properties"));
            for key in ["confirm", "token", "confirmation_token"] {
                assert!(
                    properties.contains_key(key)
                        || crate::dispatch::args::aliases_for(name).any(|alias| alias.alias == key
                            && declares_argument_alias(schema, key, alias.canonical)),
                    "{name} must advertise accepted {key} spelling"
                );
            }
        }
    }

    #[test]
    fn execute_tools_advertise_the_same_rollback_default() {
        let registry = tool_registry();
        for name in ["oracle_execute", "execute_approved"] {
            let tool = registry
                .tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap_or_else(|| panic!("{name} must be registered"));
            let commit = tool
                .input_schema
                .as_ref()
                .and_then(|schema| schema.pointer("/properties/commit/description"))
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("{name} must document commit"));
            assert!(
                commit.contains("Default false"),
                "{name} must advertise rollback-by-default: {commit}"
            );
        }
    }

    #[test]
    fn execute_tools_advertise_non_transactional_confirmation() {
        let registry = tool_registry();
        for name in ["oracle_execute", "execute_approved"] {
            let tool = registry
                .tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap_or_else(|| panic!("{name} must be registered"));
            assert!(
                tool.summary.contains("sequence NEXTVAL"),
                "{name} must disclose the permanent effect: {}",
                tool.summary
            );
            let commit = tool
                .input_schema
                .as_ref()
                .and_then(|schema| schema.pointer("/properties/commit/description"))
                .and_then(Value::as_str)
                .unwrap_or_else(|| panic!("{name} must document commit"));
            assert!(
                commit.contains("sequence NEXTVAL") && commit.contains("persist"),
                "{name} commit docs must cover rollback-default non-transactional effects: {commit}"
            );
        }

        let canonical = registry
            .tools
            .iter()
            .find(|tool| tool.name == "oracle_execute")
            .expect("oracle_execute must be registered");
        assert!(
            canonical.summary.contains("does not fetch rows"),
            "oracle_execute must disclose its query-fetch limitation: {}",
            canonical.summary
        );
        let confirm = canonical
            .input_schema
            .as_ref()
            .and_then(|schema| schema.pointer("/properties/confirm/description"))
            .and_then(Value::as_str)
            .expect("oracle_execute must document confirm");
        assert!(confirm.contains("commit=false"));
    }

    #[test]
    fn dbms_output_tools_advertise_compatibility_aliases() {
        let registry = tool_registry();
        for name in ["oracle_execute", "execute_approved"] {
            let tool = registry
                .tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap_or_else(|| panic!("{name} must be registered"));
            let schema = tool
                .input_schema
                .as_ref()
                .unwrap_or_else(|| panic!("{name} must advertise an input schema"));
            let properties = schema
                .get("properties")
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("{name} must advertise object properties"));
            for key in [
                "capture_dbms_output",
                "dbms_output",
                "dbms_output_max_lines",
                "max_dbms_output_lines",
                "dbms_output_max_chars",
                "max_dbms_output_chars",
            ] {
                assert!(
                    properties.contains_key(key)
                        || crate::dispatch::args::aliases_for(name).any(|alias| alias.alias == key
                            && declares_argument_alias(schema, key, alias.canonical)),
                    "{name} must advertise accepted {key} spelling"
                );
            }
        }
    }

    #[test]
    fn compile_tools_advertise_warning_aliases() {
        let registry = tool_registry();
        for name in ["oracle_compile_object", "compile_object"] {
            let tool = registry
                .tools
                .iter()
                .find(|tool| tool.name == name)
                .unwrap_or_else(|| panic!("{name} must be registered"));
            let schema = tool
                .input_schema
                .as_ref()
                .unwrap_or_else(|| panic!("{name} must advertise an input schema"));
            let properties = schema
                .get("properties")
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("{name} must advertise object properties"));
            assert!(properties.contains_key("warnings"), "{name}");
            assert!(
                !properties.contains_key("enable_warnings")
                    && declares_argument_alias(schema, "enable_warnings", "warnings"),
                "{name} must advertise accepted enable_warnings spelling"
            );
        }
    }

    #[test]
    fn accepted_argument_spellings_stay_advertised() {
        let registry = tool_registry();
        let cases: &[(&str, &[&str])] = &[
            ("oracle_switch_profile", &["profile", "db"]),
            (
                "oracle_set_session_level",
                &[
                    "level",
                    "target_level",
                    "ttl_seconds",
                    "execute",
                    "confirm",
                    "token",
                    "confirmation_token",
                    "action",
                ],
            ),
            (
                "oracle_query",
                &[
                    "sql",
                    "binds",
                    "cursor",
                    "max_rows",
                    "limit",
                    "max_result_bytes",
                    "max_lob_chars",
                    "max_blob_bytes",
                    "max_col_width",
                    "deep_decode",
                    "max_structured_rows",
                    "max_structured_cells",
                    "max_structured_bytes",
                    "max_structured_depth",
                    "numbers_as_float",
                    "timeout_seconds",
                    "max_query_cost",
                    "read_only_standby",
                    "allow_plan_table_write",
                ],
            ),
            (
                "oracle_semantic_search",
                &[
                    "over",
                    "query_vector",
                    "query_text",
                    "k",
                    "metric",
                    "filter",
                    "timeout_seconds",
                ],
            ),
            (
                "oracle_execute",
                &[
                    "sql",
                    "binds",
                    "commit",
                    "confirm",
                    "token",
                    "confirmation_token",
                    "capture_dbms_output",
                    "dbms_output",
                    "dbms_output_max_lines",
                    "max_dbms_output_lines",
                    "dbms_output_max_chars",
                    "max_dbms_output_chars",
                    "timeout_seconds",
                ],
            ),
            (
                "execute_approved",
                &[
                    "token",
                    "confirm",
                    "confirmation_token",
                    "sql",
                    "commit",
                    "timeout_seconds",
                    "save_output",
                    "capture_dbms_output",
                    "dbms_output",
                    "dbms_output_max_lines",
                    "max_dbms_output_lines",
                    "dbms_output_max_chars",
                    "max_dbms_output_chars",
                ],
            ),
            (
                "oracle_compile_object",
                &[
                    "object_type",
                    "owner",
                    "name",
                    "object_name",
                    "plscope",
                    "warnings",
                    "enable_warnings",
                    "execute",
                    "confirm",
                    "token",
                    "confirmation_token",
                    "timeout_seconds",
                ],
            ),
            (
                "oracle_create_or_replace",
                &[
                    "source_code",
                    "sql",
                    "ddl",
                    "execute",
                    "confirm",
                    "token",
                    "confirmation_token",
                    "include_errors",
                    "timeout_seconds",
                ],
            ),
            (
                "oracle_patch_source",
                &[
                    "owner",
                    "name",
                    "object_name",
                    "object_type",
                    "old_text",
                    "search_text",
                    "new_text",
                    "replacement",
                    "max_chars",
                    "execute",
                    "confirm",
                    "token",
                    "confirmation_token",
                    "include_errors",
                    "timeout_seconds",
                ],
            ),
            ("read_patch_preview", &["name", "object_name", "max_chars"]),
            (
                "deploy_ddl",
                &[
                    "name",
                    "ddl",
                    "sql",
                    "source_code",
                    "execute",
                    "confirm",
                    "token",
                    "confirmation_token",
                    "wait_seconds",
                    "include_errors",
                    "timeout_seconds",
                ],
            ),
            (
                "oracle_schema_inspect",
                &["owner", "object_type", "name_like", "max_rows", "limit"],
            ),
            (
                "oracle_search_objects",
                &[
                    "owner",
                    "object_type",
                    "object_types",
                    "name_like",
                    "detail_level",
                    "detail",
                    "max_rows",
                    "limit",
                    "fleet",
                ],
            ),
            (
                "oracle_orient",
                &["owner", "include", "fleet", "max_rows", "limit", "cursor"],
            ),
            ("oracle_list_schemas", &["name_like", "max_rows", "limit"]),
            (
                "oracle_describe",
                &["owner", "table", "table_name", "name", "max_rows", "limit"],
            ),
            (
                "describe_table",
                &["owner", "table", "table_name", "name", "max_rows", "limit"],
            ),
            ("oracle_describe_index", &["owner", "name", "index_name"]),
            ("describe_index", &["owner", "name", "index_name"]),
            (
                "oracle_describe_trigger",
                &["owner", "name", "trigger_name"],
            ),
            ("describe_trigger", &["owner", "name", "trigger_name"]),
            ("oracle_describe_view", &["owner", "name", "view_name"]),
            ("describe_view", &["owner", "name", "view_name"]),
            (
                "oracle_get_ddl",
                &["object_type", "owner", "name", "object_name"],
            ),
            ("get_ddl", &["object_type", "owner", "name", "object_name"]),
            (
                "oracle_get_source",
                &[
                    "owner",
                    "name",
                    "object_name",
                    "object_type",
                    "max_chars",
                    "from_line",
                    "to_line",
                ],
            ),
            (
                "get_object_source",
                &["owner", "name", "object_name", "object_type", "max_chars"],
            ),
            (
                "oracle_sample_rows",
                &["owner", "table", "table_name", "max_rows", "limit"],
            ),
            (
                "oracle_read_clob",
                &[
                    "owner",
                    "table",
                    "table_name",
                    "clob_column",
                    "clob_col",
                    "pk_column",
                    "pk_col",
                    "pk_value",
                    "pk_val",
                    "max_chars",
                ],
            ),
            (
                "get_clob",
                &[
                    "owner",
                    "table",
                    "table_name",
                    "clob_column",
                    "clob_col",
                    "pk_column",
                    "pk_col",
                    "pk_value",
                    "pk_val",
                    "max_chars",
                ],
            ),
            (
                "oracle_compile_errors",
                &["owner", "name", "object_name", "max_rows", "limit"],
            ),
            (
                "get_errors",
                &["owner", "name", "object_name", "max_rows", "limit"],
            ),
            (
                "oracle_search_source",
                &[
                    "owner",
                    "needle",
                    "object_type",
                    "name_like",
                    "max_rows",
                    "limit",
                    "max_line_chars",
                ],
            ),
            (
                "oracle_plscope_inspect",
                &["owner", "name", "object_name", "max_rows", "limit"],
            ),
            (
                "oracle_explain_plan",
                &["sql", "read_only_standby", "allow_plan_table_write"],
            ),
        ];

        for (tool_name, spellings) in cases {
            let tool = registry
                .tools
                .iter()
                .find(|tool| tool.name == *tool_name)
                .unwrap_or_else(|| panic!("{tool_name} must be registered"));
            let schema = tool.input_schema.as_ref().expect("schema");
            let properties = schema
                .get("properties")
                .and_then(Value::as_object)
                .unwrap_or_else(|| panic!("{tool_name} must advertise object properties"));
            for spelling in *spellings {
                assert!(
                    properties.contains_key(*spelling)
                        || crate::dispatch::args::aliases_for(tool_name)
                            .any(|alias| alias.alias == *spelling
                                && declares_argument_alias(schema, spelling, alias.canonical)),
                    "{tool_name} must advertise accepted argument spelling {spelling}"
                );
            }
        }
    }

    #[test]
    fn capabilities_reflects_feature_tiers_and_the_tool_surface() {
        let caps = capabilities("0.1.0", true, false);
        assert!(caps.features.live_db);
        assert_eq!(caps.features.engine, cfg!(feature = "plsql-intelligence"));
        assert!(!caps.features.http_transport);
        assert_eq!(caps.tools.len(), tool_names().len());
        // A binary without Oracle-driver support still exposes HTTP transport.
        let caps = capabilities("0.1.0", false, true);
        assert!(!caps.features.live_db);
        assert!(caps.features.http_transport);
        assert!(caps.transports.iter().any(|t| t == "http"));
    }
}
