//! Unit tests for the dispatcher, relocated verbatim from the former
//! single-file `dispatch.rs`. Body indentation is preserved as-is to keep
//! every raw-string fixture byte-identical.

use super::*;
use crate::cost_budget::QueryCostBudgetStore;
use crate::registry::{tool_names, tool_registry};
use arrow_array::{Array, StringArray};
use arrow_ipc::reader::StreamReader;
use asupersync::Cx;
use asupersync::channel::mpsc;
use asupersync::runtime::RuntimeBuilder;
use base64::Engine;
use oraclemcp_config::CumulativeQueryCostBudgetConfig;
use oraclemcp_core::{DispatchCloseReason, DispatchContext, FileStore, ScopeGrant};
use oraclemcp_db::{
    CatalogQueryId, OracleBackend, OracleCell, OracleRow, QueryRowStream, QueryRowStreamStart,
};
use oraclemcp_guard::SET_TRANSACTION_READ_ONLY;
use oraclemcp_guard::corpus::{CorpusAuthenticity, CorpusRecord, ReasonCategory};
use std::fs;
use std::io::{Cursor, Write};
use std::path::{Path, PathBuf};
use std::sync::Barrier;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Synthetic producer commitments for token protocol unit tests only. Dispatch
// tests obtain their facts from the production producers.
pub(super) fn unit_approval_binding(
    envelope: &str,
    generations: ImpactGenerations,
) -> oraclemcp_guard::ImpactBindingV1 {
    use oraclemcp_guard::impact_binding::{DecisiveField::*, ObjectFact};
    let mut binding = local_impact(envelope, generations);
    binding.decisive.edition = FieldStatus::Computed {
        value: "ORA$BASE".into(),
    };
    binding.decisive.current_schema = FieldStatus::Computed {
        value: "UNIT_FIXTURE".into(),
    };
    binding.decisive.objects = FieldStatus::Computed {
        value: vec![ObjectFact {
            identity: FieldStatus::Computed {
                value: "UNIT_FIXTURE.T.TABLE.42".into(),
            },
            status: FieldStatus::Computed {
                value: "VALID".into(),
            },
            source_hash: FieldStatus::not_collected(),
            dependency_hash: FieldStatus::not_collected(),
            trigger_hash: FieldStatus::not_collected(),
        }],
    };
    for field in [
        ExecutionIdentity,
        MutationEffectClosure,
        Rows,
        Dependents,
        PredictedInvalidSet,
        DdlEffectClosure,
        SourceEffects,
        Reversibility,
        ProfileCeiling,
        OAuthCeiling,
        ClosureFactKey,
        RoutineEffects,
        MaskingProfileOutput,
    ] {
        binding.decisive.action_fields.insert(
            field,
            FieldStatus::Computed {
                value: ActionEnvelopeV1::statement_digest(&format!("unit producer {field:?}")),
            },
        );
    }
    binding
}

#[cfg(not(feature = "plsql-intelligence"))]
fn assert_engine_free_compile_error(error: &ErrorEnvelope) {
    assert!(
        matches!(
            error.error_class,
            ErrorClass::ForbiddenStatement | ErrorClass::RepreviewRequired
        ),
        "{error:?}"
    );
    assert_eq!(
        error
            .structured_reason
            .as_ref()
            .map(|reason| reason.category),
        Some(ReasonCategory::ParseCallbackUnproven)
    );
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
}

// These unit-only counterparts retain the existing dictionary fixtures. Every
// attempt to execute or commit is independently counted and fails the test;
// none of these fixtures is evidence of live Oracle behaviour.
#[cfg(not(feature = "plsql-intelligence"))]
#[derive(Default)]
struct EngineFreeSourceCalls {
    reads: AtomicUsize,
    writes: AtomicUsize,
}

#[cfg(not(feature = "plsql-intelligence"))]
struct EngineFreeSourceRecorder {
    calls: Arc<EngineFreeSourceCalls>,
}

#[cfg(not(feature = "plsql-intelligence"))]
#[async_trait::async_trait(?Send)]
impl OracleConnection for EngineFreeSourceRecorder {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.calls.reads.fetch_add(1, Ordering::SeqCst);
        SourceLookupMock.describe(cx).await
    }
    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.calls.reads.fetch_add(1, Ordering::SeqCst);
        if sql == CatalogQueryId::GetDdl.spec().sql {
            OneRowMock.query_rows(cx, sql, binds).await
        } else {
            SourceLookupMock.query_rows(cx, sql, binds).await
        }
    }
    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        self.calls.writes.fetch_add(1, Ordering::SeqCst);
        Err(DbError::Internal(
            "engine-free source DDL reached execute".into(),
        ))
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        self.calls.writes.fetch_add(1, Ordering::SeqCst);
        Err(DbError::Internal(
            "engine-free source DDL reached commit".into(),
        ))
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

#[cfg(not(feature = "plsql-intelligence"))]
fn engine_free_source_dispatcher() -> (OracleDispatcher, Arc<EngineFreeSourceCalls>) {
    let calls = Arc::new(EngineFreeSourceCalls::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(EngineFreeSourceRecorder {
            calls: Arc::clone(&calls),
        }),
        Some("engine-free-compile".into()),
        ddl_level(),
    );
    (dispatcher, calls)
}

#[cfg(not(feature = "plsql-intelligence"))]
use write_authorization::assert_engine_free_compile_requests;

#[cfg(not(feature = "plsql-intelligence"))]
fn assert_engine_free_compile_counterpart(cases: &[(&str, Value)]) {
    for (tool, args) in cases {
        let (dispatcher, calls) = engine_free_source_dispatcher();
        assert_engine_free_compile_requests(&dispatcher, &calls, tool, args.clone());
    }
}

#[cfg(not(feature = "plsql-intelligence"))]
fn source_tool_needs_engine(name: &str) -> bool {
    matches!(
        canonical_tool_name(name),
        "oracle_compile_object" | "oracle_create_or_replace" | "oracle_patch_source"
    ) || name == "deploy_ddl"
}

struct ZeroCallOracleConnection {
    calls: Arc<AtomicUsize>,
}

impl ZeroCallOracleConnection {
    fn unexpected_call<T>(&self) -> Result<T, DbError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(DbError::Internal(
            "invalid enum reached the Oracle connection".to_owned(),
        ))
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for ZeroCallOracleConnection {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        self.unexpected_call()
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        self.unexpected_call()
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.unexpected_call()
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        _sql: &str,
        _binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.unexpected_call()
    }

    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        self.unexpected_call()
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        self.unexpected_call()
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        self.unexpected_call()
    }

    fn call_timeout(&self) -> Result<Option<Duration>, DbError> {
        self.unexpected_call()
    }

    fn set_call_timeout(&self, _timeout: Option<Duration>) -> Result<(), DbError> {
        self.unexpected_call()
    }

    fn request_deadline(&self, _cx: &Cx) -> Result<Option<asupersync::Time>, DbError> {
        self.unexpected_call()
    }

    fn set_request_deadline(
        &self,
        _cx: &Cx,
        _deadline: Option<asupersync::Time>,
    ) -> Result<(), DbError> {
        self.unexpected_call()
    }

    fn request_quota(&self, _cx: &Cx) -> Result<Option<oraclemcp_db::DbRequestQuota>, DbError> {
        self.unexpected_call()
    }

    fn set_request_quota(
        &self,
        _cx: &Cx,
        _quota: Option<oraclemcp_db::DbRequestQuota>,
    ) -> Result<(), DbError> {
        self.unexpected_call()
    }
}

#[test]
fn wrong_enum_arguments_are_refused_before_any_oracle_connection_call() {
    let cases = [
        (
            "oracle_search_objects",
            json!({ "owner": "APP", "detail_level": "bogus" }),
        ),
        (
            "oracle_get_ddl",
            json!({ "object_type": "bogus", "owner": "APP", "name": "T" }),
        ),
        (
            "get_ddl",
            json!({ "object_type": "bogus", "owner": "APP", "object_name": "T" }),
        ),
        ("oracle_top_queries", json!({ "metric": "bogus" })),
        #[cfg(feature = "plsql-intelligence")]
        (
            "oracle_plsql_blast_radius",
            json!({
                "schemas": ["APP"],
                "include_plscope": false,
                "changeset": { "objects": [], "unclassified_files": [] },
                "mode": "bogus",
            }),
        ),
    ];

    for (tool, arguments) in cases {
        let calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = OracleDispatcher::new(Box::new(ZeroCallOracleConnection {
            calls: Arc::clone(&calls),
        }));

        let error = dispatcher
            .dispatch(tool, arguments)
            .expect_err("wrong enum value is refused before connection access");
        assert_eq!(
            error.error_class,
            ErrorClass::InvalidArguments,
            "tool {tool}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "tool {tool}");
    }
}

fn run_with_current_cx(f: impl FnOnce(&Cx)) {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    runtime.block_on(async {
        let cx = Cx::current().expect("block_on installs a current Cx");
        f(&cx);
    });
}

#[test]
fn generated_read_guard_refusal_keeps_forbidden_statement_issue_42() {
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    runtime.block_on(async {
        let cx = Cx::current().expect("block_on installs a current Cx");
        let (envelope, records) = audit_wiring::generated_read_guard_refusal_with_audit(&cx).await;
        assert_eq!(envelope.error_class, ErrorClass::PolicyDenied);
        assert_eq!(
            envelope.next_steps,
            ["use a CatalogQueryId for server-owned dictionary reads"]
        );
        assert_eq!(
            envelope
                .structured_reason
                .as_ref()
                .map(|reason| reason.category),
            Some(ReasonCategory::UnprovenSideEffect)
        );
        assert_eq!(records.len(), 1, "refusal creates a signed FAILED record");
        let record = &records[0];
        assert_eq!(record.outcome, oraclemcp_audit::AuditOutcome::Failed);
        assert!(record.signature.is_some());
        let cause = record
            .failure
            .as_ref()
            .expect("FAILED refusal record retains its typed cause");
        assert_eq!(cause.error_class(), "POLICY_DENIED");
        assert_eq!(cause.ora_code(), None);
        assert_eq!(cause.reason_category(), Some("UNPROVEN_SIDE_EFFECT"));
    });
}

#[test]
fn impact_attached_to_every_minting_preview() {
    // Discover the preview surface from its advertised result schema. The
    // argument fixtures below only supply valid inputs; they do not select
    // which tools are in scope for this test.
    let mut tested = 0;
    for tool in tool_registry().tools {
        let Some(schema) = tool.output_schema.as_ref() else {
            continue;
        };
        let carries_confirmation = schema.pointer("/properties/confirmation").is_some()
            || schema.pointer("/properties/execute_confirmation").is_some();
        if !carries_confirmation {
            continue;
        }
        tested += 1;
        assert!(
            schema.pointer("/properties/impact").is_some(),
            "{}",
            tool.name
        );

        let dispatcher = if matches!(
            tool.name.as_str(),
            "oracle_set_session_level" | "enable_writes"
        ) {
            OracleDispatcher::new_with_profile_level(
                Box::new(OneRowMock),
                Some("dev".to_owned()),
                SessionLevelState::new(OperatingLevel::Admin, false),
            )
        } else if matches!(tool.name.as_str(), "oracle_patch_source" | "patch_package") {
            OracleDispatcher::new_with_profile_level(
                Box::new(SourceLookupMock),
                Some("dev".to_owned()),
                ddl_level(),
            )
        } else {
            OracleDispatcher::new_with_profile_level(
                Box::new(OneRowMock),
                Some("dev".to_owned()),
                ddl_level(),
            )
        };
        let args = match tool.name.as_str() {
            "oracle_preview_sql" | "preview_sql" => {
                json!({"sql": "UPDATE OMCP_T SET N = N WHERE ID = 1", "commit": true})
            }
            "oracle_set_session_level" => json!({"level": "READ_WRITE"}),
            _ => args_for(&tool.name),
        };
        #[cfg(not(feature = "plsql-intelligence"))]
        if source_tool_needs_engine(&tool.name) {
            assert_engine_free_compile_counterpart(&[(&tool.name, args)]);
            continue;
        }
        let result = dispatcher
            .dispatch(&tool.name, args)
            .unwrap_or_else(|error| panic!("{} preview failed: {error:?}", tool.name));
        for field in [
            "rows",
            "dependents",
            "effects",
            "sast",
            "cost",
            "locks",
            "reversibility",
        ] {
            if field == "rows" && canonical_tool_name(&tool.name) == "oracle_preview_sql" {
                assert_eq!(result["impact"][field]["status"], "estimated");
                assert_eq!(
                    result["impact"][field]["value"]["kind"],
                    "snapshot_estimate"
                );
                assert_eq!(
                    result["impact"]["binding"]["decisive"]["action_fields"]["rows"]["status"],
                    "computed"
                );
                continue;
            }
            if field == "reversibility"
                && !matches!(canonical_tool_name(&tool.name), "oracle_set_session_level")
            {
                assert_eq!(
                    result["impact"][field]["status"], "computed",
                    "{}",
                    tool.name
                );
                continue;
            }
            if field == "dependents"
                && matches!(
                    canonical_tool_name(&tool.name),
                    "oracle_preview_sql"
                        | "oracle_compile_object"
                        | "oracle_create_or_replace"
                        | "oracle_patch_source"
                        | "deploy_ddl"
                )
            {
                if result["required_level"].as_str() == Some("READ_WRITE") {
                    assert_eq!(
                        result["impact"][field],
                        json!({"status":"not_applicable","reason":"no_effect"}),
                        "{}",
                        tool.name
                    );
                } else if cfg!(feature = "plsql-intelligence") {
                    assert_eq!(
                        result["impact"][field]["status"], "estimated",
                        "{}",
                        tool.name
                    );
                    if result["impact"]["binding"]["decisive"]["action_fields"]["predicted_invalid_set"]
                        ["status"]
                        == "computed"
                    {
                        assert_eq!(
                            result["impact"][field]["value"]["predicted_invalid_count"], 0,
                            "the complete fixture has no dependent edges"
                        );
                    } else {
                        assert!(
                            result["impact"][field]["value"]["predicted_invalid_count"].is_null()
                        );
                        assert!(
                            !result["impact"][field]["value"]["uncertainties"]
                                .as_array()
                                .unwrap()
                                .is_empty(),
                            "{} must expose incomplete prediction inputs",
                            tool.name
                        );
                    }
                } else {
                    assert_eq!(
                        result["impact"][field],
                        json!({"status":"unavailable","reason":"engine_not_wired"}),
                        "{}",
                        tool.name
                    );
                }
                continue;
            }
            // Source-changing previews carry the served engine's facts (.16.5).
            let source_tool = matches!(
                canonical_tool_name(&tool.name),
                "oracle_compile_object" | "oracle_create_or_replace" | "oracle_patch_source"
            ) || tool.name == "deploy_ddl";
            if matches!(field, "effects" | "sast")
                && matches!(canonical_tool_name(&tool.name), "oracle_preview_sql")
            {
                // The UPDATE fixture calls no routine and changes no source.
                assert_eq!(
                    result["impact"][field],
                    json!({"status":"not_applicable","reason":"no_source"}),
                    "{} {field}",
                    tool.name
                );
                continue;
            }
            if matches!(field, "effects" | "sast") && source_tool {
                let status = &result["impact"][field];
                if cfg!(feature = "plsql-intelligence") {
                    // Source impact retains typed statuses for unsupported
                    // analyses; the patch fixture itself is valid PL/SQL.
                    assert!(
                        matches!(status["status"].as_str(), Some("computed" | "estimated"))
                            || *status == json!({"status":"not_applicable","reason":"no_source"})
                            || *status == json!({"status":"unavailable","reason":"engine_failed"}),
                        "{} {field}: {status}",
                        tool.name
                    );
                } else {
                    // A non-PL/SQL target has no source fields with or
                    // without the engine.
                    assert!(
                        *status == json!({"status":"unavailable","reason":"engine_not_wired"})
                            || *status == json!({"status":"not_applicable","reason":"no_source"}),
                        "{} {field}: {status}",
                        tool.name
                    );
                }
                continue;
            }
            assert_eq!(
                result["impact"][field]["status"], "unavailable",
                "{} {field}",
                tool.name
            );
            let reason =
                if field == "rows" && canonical_tool_name(&tool.name) == "oracle_preview_sql" {
                    "catalog_unavailable"
                } else {
                    "not_collected"
                };
            assert_eq!(
                result["impact"][field]["reason"], reason,
                "{} {field}",
                tool.name
            );
        }
        assert_eq!(result["impact"]["binding"]["version"], 1, "{}", tool.name);
        assert!(
            result
                .pointer("/confirmation/confirm")
                .and_then(Value::as_str)
                .is_some()
                || result
                    .pointer("/execute_confirmation/confirm")
                    .and_then(Value::as_str)
                    .is_some(),
            "{} did not mint a confirmation: {result}",
            tool.name
        );
    }
    assert!(
        tested >= 10,
        "registry discovered only {tested} minting previews"
    );
}

/// Decode the public Arrow response shape back into the exact JSON row values
/// promised by `arrow_cell_encoding`. This is intentionally a consumer-side
/// test helper, rather than reaching into the encoder's implementation.
fn decode_arrow_json_rows(output: &Value) -> Vec<Value> {
    assert_eq!(
        output["arrow_cell_encoding"],
        json!(ARROW_CELL_ENCODING),
        "Arrow response advertises its lossless cell encoding"
    );
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(
            output["arrow_ipc_b64"]
                .as_str()
                .expect("Arrow response has base64 IPC"),
        )
        .expect("Arrow response base64 decodes");
    let mut reader = StreamReader::try_new(Cursor::new(bytes), None).expect("IPC stream opens");
    let batch = reader
        .next()
        .expect("IPC stream has one result batch")
        .expect("IPC batch decodes");
    assert!(
        reader.next().is_none(),
        "a paginated oracle_query page is one Arrow IPC batch"
    );

    (0..batch.num_rows())
        .map(|row_index| {
            let mut row = serde_json::Map::new();
            for (column_index, field) in batch.schema().fields().iter().enumerate() {
                let values = batch
                    .column(column_index)
                    .as_any()
                    .downcast_ref::<StringArray>()
                    .expect("Arrow query fields are UTF-8 JSON literals");
                let value = if values.is_null(row_index) {
                    Value::Null
                } else {
                    serde_json::from_str(values.value(row_index))
                        .expect("Arrow JSON literal decodes")
                };
                row.insert(field.name().to_owned(), value);
            }
            Value::Object(row)
        })
        .collect()
}

fn session_bundle(conn: impl OracleConnection + 'static) -> ProfileConnectionBundle {
    ProfileConnectionBundle::new(Box::new(conn), None)
}

struct SemanticGuardState {
    caller_queries: AtomicUsize,
    caller_sql: Mutex<Vec<String>>,
    caller_binds: Mutex<Vec<Vec<OracleBind>>>,
    read_events: Mutex<Vec<String>>,
    compatible: Mutex<Option<String>>,
    compatible_query_unavailable: Mutex<bool>,
    embedding_models: Mutex<Vec<String>>,
    fga_handler_table: Mutex<Option<String>>,
    /// R36: ALL_AUDIT_POLICIES answers ORA-00942, as for a least-privilege
    /// account without dictionary access.
    fga_catalog_unreadable: Mutex<bool>,
    /// Simulate unreadable OLS/RAS/Redaction evidence while ordinary table
    /// reads remain available to the account.
    security_catalog_unreadable: Mutex<bool>,
    virtual_column_default: Mutex<Option<String>>,
}

impl Default for SemanticGuardState {
    fn default() -> Self {
        Self {
            caller_queries: AtomicUsize::new(0),
            caller_sql: Mutex::new(Vec::new()),
            caller_binds: Mutex::new(Vec::new()),
            read_events: Mutex::new(Vec::new()),
            compatible: Mutex::new(Some("23.4.0.0.0".to_owned())),
            compatible_query_unavailable: Mutex::new(false),
            embedding_models: Mutex::new(vec!["LOCAL_ONNX_MODEL".to_owned()]),
            fga_handler_table: Mutex::new(None),
            fga_catalog_unreadable: Mutex::new(false),
            security_catalog_unreadable: Mutex::new(false),
            virtual_column_default: Mutex::new(None),
        }
    }
}

struct SemanticGuardMock {
    state: Arc<SemanticGuardState>,
}

fn semantic_row(columns: &[(&str, Option<&str>)]) -> OracleRow {
    OracleRow {
        columns: columns
            .iter()
            .map(|(name, value)| {
                (
                    (*name).to_owned(),
                    OracleCell::new("VARCHAR2", value.map(str::to_owned)),
                )
            })
            .collect(),
    }
}

fn string_bind(binds: &[OracleBind], index: usize) -> Option<&str> {
    match binds.get(index) {
        Some(OracleBind::String(value)) => Some(value),
        _ => None,
    }
}

fn relation_security_probe_rows(id: CatalogQueryId) -> Vec<OracleRow> {
    match id {
        CatalogQueryId::ClosureIdentity => vec![semantic_row(&[
            ("DBID", Some("424242")),
            ("CONTAINER_NAME", Some("FREEPDB1")),
            ("EDITION_NAME", Some("ORA$BASE")),
        ])],
        CatalogQueryId::OlsInstallationEvidence => {
            vec![semantic_row(&[("VALUE", Some("FALSE"))])]
        }
        CatalogQueryId::RedactionInstallationEvidence => {
            vec![semantic_row(&[("DATA_REDACTION", Some("FALSE"))])]
        }
        CatalogQueryId::ReadOlsTablePolicies
        | CatalogQueryId::ReadOlsSchemaPolicies
        | CatalogQueryId::ReadRasPolicies
        | CatalogQueryId::MutationRasPolicies
        | CatalogQueryId::ReadRedactionPolicies => Vec::new(),
        _ => unreachable!("only relation-security catalog queries use this helper"),
    }
}

fn mock_relation_security_probe_rows(sql: &str) -> Option<Vec<OracleRow>> {
    [
        CatalogQueryId::ClosureIdentity,
        CatalogQueryId::OlsInstallationEvidence,
        CatalogQueryId::RedactionInstallationEvidence,
        CatalogQueryId::ReadOlsTablePolicies,
        CatalogQueryId::ReadOlsSchemaPolicies,
        CatalogQueryId::ReadRasPolicies,
        CatalogQueryId::MutationRasPolicies,
        CatalogQueryId::ReadRedactionPolicies,
    ]
    .into_iter()
    .find(|id| sql == id.spec().sql)
    .map(relation_security_probe_rows)
}

/// Shared live-catalog model for dispatcher mocks whose test concern is above
/// semantic resolution. Dedicated security tests use `SemanticGuardMock`
/// instead, so views, policies, and callables are never cleared by this model.
use action_envelope::{
    mock_approval_count_rows, mock_complete_dependencies, mock_plain_table_dictionary,
};

fn semantic_policy_rows_for(sql: &str, binds: &[OracleBind]) -> Vec<OracleRow> {
    let normalized = sql.to_ascii_lowercase();
    if normalized.contains("object_owner = :1")
        || normalized.contains("(object_owner, object_name) in")
    {
        return binds
            .chunks_exact(2)
            .any(|pair| string_bind(pair, 1) == Some("POLICY_TABLE"))
            .then(|| semantic_row(&[("POLICY_NAME", Some("P"))]))
            .into_iter()
            .collect();
    }
    vec![semantic_row(&[("POLICY_NAME", Some("VISIBLE_POLICY"))])]
}

fn semantic_tab_col_rows_for(sql: &str) -> Vec<OracleRow> {
    if sql.to_ascii_lowercase().contains("virtual_column = 'yes'") {
        return Vec::new();
    }
    vec![semantic_row(&[("COLUMN_NAME", Some("ID"))])]
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for SemanticGuardMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn open_policy_observation_session(
        &self,
        _cx: &Cx,
    ) -> Result<Box<dyn OracleConnection>, DbError> {
        Ok(Box::new(Self {
            state: Arc::clone(&self.state),
        }))
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            session_user: Some("APP".to_owned()),
            current_edition: Some("ORA$BASE".to_owned()),
            // This is independent connection metadata, not the catalog query
            // exercised below. It models the FREE 23ai served-session proof.
            server_version: Some("23.26.2.0.0".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.state
            .read_events
            .lock()
            .expect("read events lock")
            .push(format!("query:{sql}"));
        if sql == CatalogQueryId::ReadRasPolicies.spec().sql
            && *self
                .state
                .security_catalog_unreadable
                .lock()
                .expect("security catalog fixture lock")
        {
            return Err(DbError::ServerQuery(
                "ORA-00942: table or view does not exist".to_owned(),
            ));
        }
        if let Some(rows) = mock_relation_security_probe_rows(sql) {
            return Ok(rows);
        }
        let normalized = sql.to_ascii_lowercase();
        if normalized.contains("dbms_flashback.get_system_change_number") {
            return Ok(vec![semantic_row(&[("OBSERVED_SCN", Some("424242"))])]);
        }
        if normalized.contains("sys_context('userenv', 'session_user')") {
            let mut context = semantic_row(&[
                ("SESSION_USER", Some("APP")),
                ("CURRENT_SCHEMA", Some("APP")),
                ("EDITION_NAME", Some("ORA$BASE")),
            ]);
            if normalized.contains("session_roles") {
                context
                    .columns
                    .push(("ROLE".to_owned(), OracleCell::new("VARCHAR2", None)));
            }
            if normalized.contains("row_kind") {
                context.columns.push((
                    "ROW_KIND".to_owned(),
                    OracleCell::new("VARCHAR2", Some("CONTEXT".to_owned())),
                ));
            }
            return Ok(vec![context]);
        }
        if normalized.contains("from sys.session_roles") {
            return Ok(Vec::new());
        }
        if normalized.contains("from sys.v_$parameter") && normalized.contains("compatible") {
            if *self
                .state
                .compatible_query_unavailable
                .lock()
                .expect("semantic capability error lock")
            {
                return Err(DbError::ServerQuery(
                    "ORA-00942: table or view does not exist".to_owned(),
                ));
            }
            let compatible = self
                .state
                .compatible
                .lock()
                .expect("semantic capability lock")
                .clone();
            return Ok(compatible
                .as_deref()
                .map(|value| semantic_row(&[("COMPATIBLE", Some(value))]))
                .into_iter()
                .collect());
        }
        if normalized.contains("from sys.user_mining_models") {
            let models = self
                .state
                .embedding_models
                .lock()
                .expect("semantic model lock")
                .clone();
            return Ok(models
                .iter()
                .map(|model| semantic_row(&[("MODEL_NAME", Some(model.as_str()))]))
                .collect());
        }
        if normalized.contains("from sys.all_objects") {
            let name = string_bind(binds, 1).unwrap_or_default();
            let kind = match name {
                "ORDERS" | "POLICY_TABLE" => "TABLE",
                "ORDERS_ALIAS" => "SYNONYM",
                "SIDE_VIEW" => "VIEW",
                "DANGEROUS_FN" => "FUNCTION",
                _ => return Ok(Vec::new()),
            };
            return Ok(vec![semantic_row(&[
                ("OWNER", Some("APP")),
                ("OBJECT_NAME", Some(name)),
                ("OBJECT_TYPE", Some(kind)),
                ("OBJECT_ID", Some("42")),
                ("STATUS", Some("VALID")),
                ("EDITION_NAME", None),
            ])]);
        }
        if normalized.contains("from sys.all_synonyms") {
            if string_bind(binds, 0) == Some("APP") && string_bind(binds, 1) == Some("ORDERS_ALIAS")
            {
                return Ok(vec![semantic_row(&[
                    ("OWNER", Some("APP")),
                    ("SYNONYM_NAME", Some("ORDERS_ALIAS")),
                    ("TABLE_OWNER", Some("APP")),
                    ("TABLE_NAME", Some("ORDERS")),
                    ("DB_LINK", None),
                    ("OBJECT_ID", Some("43")),
                    ("STATUS", Some("VALID")),
                    ("EDITION_NAME", None),
                ])]);
            }
            return Ok(Vec::new());
        }
        if normalized.contains("from sys.all_arguments") {
            return Ok(vec![semantic_row(&[
                ("SUBPROGRAM_ID", Some("1")),
                ("OVERLOAD", None),
                ("POSITION", Some("0")),
                ("DATA_LEVEL", Some("0")),
                ("IN_OUT", Some("OUT")),
                ("DEFAULTED", Some("N")),
            ])]);
        }
        if normalized.contains("select data_type, data_type_owner from sys.all_tab_columns") {
            let data_type = match string_bind(binds, 2) {
                Some("DOC") => "JSON",
                Some("ADDRESS") => "ADDRESS_T",
                _ => return Ok(Vec::new()),
            };
            return Ok(vec![semantic_row(&[
                ("DATA_TYPE", Some(data_type)),
                (
                    "DATA_TYPE_OWNER",
                    (data_type == "ADDRESS_T").then_some("APP"),
                ),
            ])]);
        }
        if normalized.contains("from sys.all_type_attrs") {
            if string_bind(binds, 0) == Some("APP")
                && string_bind(binds, 1) == Some("ADDRESS_T")
                && string_bind(binds, 2) == Some("CITY")
            {
                return Ok(vec![semantic_row(&[
                    ("ATTR_NAME", Some("CITY")),
                    ("ATTR_TYPE_OWNER", None),
                    ("ATTR_TYPE_NAME", Some("VARCHAR2")),
                    ("ATTR_TYPE_MOD", None),
                ])]);
            }
            return Ok(Vec::new());
        }
        if normalized.contains("from sys.all_json_columns") {
            return Ok(Vec::new());
        }
        if normalized.contains("from sys.all_tab_columns")
            && normalized.contains("column_name = :1")
        {
            let column = string_bind(binds, 0)
                .unwrap_or_default()
                .to_ascii_uppercase();
            return Ok(match column.as_str() {
                "ID" | "EMBEDDING" | "LABEL" | "DOC" | "ADDRESS" => vec![semantic_row(&[
                    ("OWNER", Some("APP")),
                    ("TABLE_NAME", Some("ORDERS")),
                    ("COLUMN_NAME", Some(column.as_str())),
                    ("COLUMN_ID", Some("1")),
                ])],
                _ => Vec::new(),
            });
        }
        if normalized.contains("from sys.all_tab_columns") && normalized.contains("table_name = :2")
        {
            let column = string_bind(binds, 2).unwrap_or_default();
            return Ok(
                (matches!(column, "ID" | "EMBEDDING" | "LABEL" | "DOC" | "ADDRESS"))
                    .then(|| {
                        semantic_row(&[("COLUMN_NAME", Some(column)), ("COLUMN_ID", Some("1"))])
                    })
                    .into_iter()
                    .collect(),
            );
        }
        if normalized.contains("from sys.all_tab_columns") {
            return Ok(Vec::new());
        }
        if normalized.contains("from sys.all_policies") {
            return Ok(semantic_policy_rows_for(sql, binds));
        }
        if normalized.contains("from sys.all_audit_policies") {
            if *self
                .state
                .fga_catalog_unreadable
                .lock()
                .expect("FGA catalog fixture lock")
            {
                return Err(DbError::Query(
                    "ORA-00942: table or view does not exist".to_owned(),
                ));
            }
            if normalized.contains("(object_schema, object_name) in") {
                let target = self
                    .state
                    .fga_handler_table
                    .lock()
                    .expect("FGA fixture lock");
                if let Some(table) = target.as_deref()
                    && binds
                        .chunks_exact(2)
                        .any(|pair| string_bind(pair, 1) == Some(table))
                {
                    return Ok(vec![semantic_row(&[
                        ("OBJECT_SCHEMA", Some("APP")),
                        ("OBJECT_NAME", Some(table)),
                        ("POLICY_NAME", Some("AUDIT_HANDLER_POLICY")),
                        ("POLICY_TEXT", None),
                        ("PF_SCHEMA", Some("APP")),
                        ("PF_PACKAGE", None),
                        ("PF_FUNCTION", Some("AUDIT_HANDLER")),
                        ("ENABLED", Some("YES")),
                        ("SEL", Some("YES")),
                        ("INS", Some("NO")),
                        ("UPD", Some("NO")),
                        ("DEL", Some("NO")),
                    ])]);
                }
            }
            return Ok(Vec::new());
        }
        if normalized.contains("from sys.all_tab_cols") {
            if normalized.contains("virtual_column = 'yes'") {
                let expression = self
                    .state
                    .virtual_column_default
                    .lock()
                    .expect("virtual column fixture lock");
                return Ok(expression
                    .as_deref()
                    .map(|expression| {
                        semantic_row(&[
                            ("OWNER", Some("APP")),
                            ("TABLE_NAME", Some("ORDERS")),
                            ("COLUMN_NAME", Some("SYS_NC00003$")),
                            ("HIDDEN_COLUMN", Some("YES")),
                            ("USER_GENERATED", Some("NO")),
                            ("DATA_DEFAULT", Some(expression)),
                        ])
                    })
                    .into_iter()
                    .collect());
            }
            return Ok(semantic_tab_col_rows_for(sql));
        }
        self.state.caller_queries.fetch_add(1, Ordering::SeqCst);
        self.state
            .caller_sql
            .lock()
            .expect("caller SQL lock")
            .push(sql.to_owned());
        self.state
            .caller_binds
            .lock()
            .expect("caller bind lock")
            .push(binds.to_vec());
        Ok(vec![semantic_row(&[("ID", Some("1"))])])
    }

    async fn execute(&self, _cx: &Cx, sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        self.state
            .read_events
            .lock()
            .expect("read events lock")
            .push(format!("execute:{sql}"));
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

fn semantic_dispatcher() -> (OracleDispatcher, Arc<SemanticGuardState>) {
    let state = Arc::new(SemanticGuardState::default());
    (
        OracleDispatcher::new(Box::new(SemanticGuardMock {
            state: Arc::clone(&state),
        })),
        state,
    )
}

#[test]
fn sample_rows_rejects_filter_and_columns_issue_36() {
    let (dispatcher, state) = semantic_dispatcher();
    let error = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({
                "table": "T",
                "columns": ["PK", "A"],
                "filter": "pk = 123",
                "limit": 1
            }),
        )
        .expect_err("unsupported projection and filter must be refused");
    assert_eq!(error.error_class, ErrorClass::InvalidArguments);
    assert!(error.message.contains("columns"), "{error:?}");
    assert!(error.message.contains("filter"), "{error:?}");
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0);
    assert!(
        state
            .read_events
            .lock()
            .expect("read events lock")
            .is_empty()
    );
}

#[test]
fn builtins_reject_unknown_properties_issue_37() {
    let (dispatcher, state) = semantic_dispatcher();
    for tool in crate::registry::tool_registry().tools {
        let error = dispatcher
            .dispatch(&tool.name, json!({"__bogus__": 1}))
            .expect_err("an undeclared property must be refused before dispatch");
        assert_eq!(
            error.error_class,
            ErrorClass::InvalidArguments,
            "{}: {error:?}",
            tool.name
        );
        assert!(
            error.message.contains("__bogus__"),
            "{}: {error:?}",
            tool.name
        );
    }
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0);
    assert!(
        state
            .read_events
            .lock()
            .expect("read events lock")
            .is_empty()
    );
}

fn write_executor_test_artifact(name: &str, cases: &[Value]) {
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    let dir = target.join("test-artifacts/read_executor");
    fs::create_dir_all(&dir).expect("create executor test artifact dir");
    let mut jsonl = cases
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    jsonl.push('\n');
    fs::write(dir.join(format!("{name}.jsonl")), jsonl).expect("write executor test artifact");
}

#[test]
fn executor_orders_parse_resolve_prove_mask_audit_execute() {
    // This records the DB-I/O order of the unmasked, unaudited path. The
    // existing masked_read_carries_audit_bound_certificate regression covers
    // the masking and audit attachment inside the same executor method.
    let (dispatcher, state) = semantic_dispatcher();
    let response = dispatcher
        .dispatch(
            "oracle_query",
            json!({"sql": "SELECT o.id FROM app.orders o"}),
        )
        .expect("a proven table read succeeds");
    assert_eq!(response["rows"][0]["ID"], json!("1"));
    let events = state.read_events.lock().expect("read events lock");
    use oraclemcp_db::CatalogQueryId as C;
    let expected_proof = [
        C::SessionContext,
        C::SessionRoles,
        C::SessionContext,
        C::SessionRoles,
        C::Objects,
        C::Objects,
        C::RelationColumn,
        C::ClosureIdentity,
        C::OlsInstallationEvidence,
        C::ReadRasPolicies,
        C::RedactionInstallationEvidence,
        C::FgaPoliciesForRelations32,
        C::FgaCatalogProof,
        C::PolicyRowsForRelations32,
        C::VirtualColumnsForRelations32,
        C::PolicyCatalogProof,
        C::TargetColumnCatalogProof,
    ];
    assert_eq!(events.len(), 21, "the exact proof and observation sequence");
    for (actual, id) in events.iter().zip(expected_proof) {
        assert_eq!(actual, &format!("query:{}", id.spec().sql));
    }
    assert_eq!(events[17], format!("execute:{SET_TRANSACTION_READ_ONLY}"));
    assert!(events[18].contains("tool=oracle_query */ SELECT o.id FROM app.orders o"));
    assert_eq!(
        events[19],
        format!("query:{}", C::PolicyObservationByObject.spec().sql)
    );
    assert_eq!(
        events[20],
        format!("query:{}", C::AllPoliciesVisibility.spec().sql)
    );
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 1);
    write_executor_test_artifact(
        "pipeline_order",
        &[
            json!({"case_id": "executor_pipeline_order", "expected": {"events": 21, "caller_queries": 1}, "actual": {"events": events.len(), "caller_queries": state.caller_queries.load(Ordering::SeqCst)}}),
        ],
    );
}

/// Read the SQL literals from the guard's checked-in corpus rather than
/// keeping a second, drifting statement list in dispatch tests.
fn adversarial_corpus_sql() -> Vec<String> {
    let source = include_str!("../../../oraclemcp-guard/tests/adversarial_corpus.rs");
    let mut statements = Vec::new();
    for marker in ["const STRICT_CORPUS:", "const CORPUS:"] {
        let section = source
            .split_once(marker)
            .expect("guard corpus section exists")
            .1
            .split_once("\n];")
            .expect("guard corpus section closes")
            .0;
        let bytes = section.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] != b'"' {
                index += 1;
                continue;
            }
            let start = index;
            index += 1;
            while index < bytes.len() {
                if bytes[index] == b'\\' {
                    index += 2;
                } else if bytes[index] == b'"' {
                    break;
                } else {
                    index += 1;
                }
            }
            assert!(index < bytes.len(), "unterminated corpus SQL literal");
            let after = section[index + 1..].trim_start();
            if after
                .strip_prefix(',')
                .is_some_and(|rest| rest.trim_start().starts_with("DangerLevel::"))
            {
                statements.push(
                    serde_json::from_str::<String>(&section[start..=index])
                        .expect("corpus SQL literal decodes"),
                );
            }
            index += 1;
        }
    }
    assert!(statements.len() >= 60, "corpus extraction lost statements");
    statements
}

#[test]
fn executor_seam_preserves_adversarial_corpus_verdicts() {
    let mut cases = Vec::new();
    for (index, sql) in adversarial_corpus_sql().into_iter().enumerate() {
        // The pre-seam semantic proof is the reference. Both paths use a fresh
        // live-session mock and the exact audit-marked bytes.
        let baseline_state = Arc::new(SemanticGuardState::default());
        let baseline_conn = SemanticGuardMock {
            state: baseline_state,
        };
        let marked = with_audit_marker(&sql, None, "oracle_query");
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds");
        let baseline = runtime.block_on(async {
            let cx = Cx::current().expect("runtime installs Cx");
            resolve_read_only_relations(
                &cx,
                &baseline_conn,
                &OracleCatalogResolverCache::new(),
                &marked,
                FgaEvidencePolicy::AdmitUnavailable,
            )
            .await
            .map(|_| ())
        });
        let (dispatcher, state) = semantic_dispatcher();
        let actual = dispatcher.dispatch("oracle_query", json!({"sql": sql}));
        let expected_class = baseline.as_ref().err().map(|error| error.error_class);
        let actual_class = actual.as_ref().err().map(|error| error.error_class);
        let actual_calls = state.caller_queries.load(Ordering::SeqCst);
        cases.push(json!({"case_id": format!("adversarial_corpus_{index}"), "expected": {"error_class": expected_class, "caller_queries": usize::from(baseline.is_ok())}, "actual": {"error_class": actual_class, "caller_queries": actual_calls}}));
        assert_eq!(
            actual_class, expected_class,
            "error class changed for {sql:?}: {actual:?} vs {baseline:?}"
        );
        assert_eq!(
            actual_calls,
            usize::from(baseline.is_ok()),
            "caller query count changed for {sql:?}"
        );
    }
    write_executor_test_artifact("adversarial_corpus", &cases);
}

#[test]
fn served_read_gate_executes_only_exact_plain_table_columns() {
    let (dispatcher, state) = semantic_dispatcher();
    dispatcher
        .dispatch(
            "oracle_query",
            json!({"sql": "SELECT o.id FROM app.orders o"}),
        )
        .expect("exact table column is proven read-only");
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 1);
}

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

#[test]
fn served_read_gate_refuses_view_policy_and_zero_arg_function_before_evaluation() {
    for sql in [
        "SELECT * FROM app.side_view",
        "SELECT * FROM app.policy_table",
        "SELECT dangerous_fn FROM app.orders",
    ] {
        let (dispatcher, state) = semantic_dispatcher();
        let error = dispatcher
            .dispatch("oracle_query", json!({"sql": sql}))
            .expect_err("hidden or executable dependency must fail closed");
        assert_eq!(error.error_class, ErrorClass::ForbiddenStatement, "{sql}");
        assert!(
            error.next_steps.iter().any(|step| {
                [
                    "oracle_schema_inspect",
                    "oracle_list_schemas",
                    "oracle_db_health",
                    "oracle_capabilities",
                ]
                .iter()
                .all(|tool| step.contains(tool))
            }),
            "view/policy refusal must redirect to sanctioned discovery tools: {error:?}"
        );
        assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0, "{sql}");
    }
}

#[test]
fn owner_qualified_column_requires_exact_catalog_proof_before_read() {
    let (dispatcher, state) = semantic_dispatcher();
    let admitted = dispatcher
        .dispatch(
            "oracle_query",
            json!({"sql": "SELECT APP.ORDERS.ID FROM APP.ORDERS"}),
        )
        .expect("the live catalog proves this exact owner-qualified column");
    assert_eq!(admitted["rows"][0]["ID"], json!("1"));
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 1);

    for (sql, expected_class) in [
        (
            "SELECT OTHER.ORDERS.ID FROM APP.ORDERS",
            ErrorClass::ObjectNotFound,
        ),
        (
            "SELECT APP.DANGEROUS_FN FROM APP.ORDERS",
            ErrorClass::ForbiddenStatement,
        ),
    ] {
        let (dispatcher, state) = semantic_dispatcher();
        let refused = dispatcher
            .dispatch("oracle_query", json!({"sql": sql}))
            .expect_err("an unproved qualifier or paren-less callable must refuse");
        assert_eq!(refused.error_class, expected_class, "{sql}: {refused:?}");
        assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0, "{sql}");
    }
}

#[test]
fn over_refusal_28_29_31_33_admitted_with_every_relation_proven() {
    let mut cases = Vec::new();
    for (issue, sql) in [
        (
            "28_order_alias",
            "SELECT ID AS ORDER_ID FROM APP.ORDERS ORDER BY ORDER_ID",
        ),
        (
            "29_join_using",
            "SELECT ID FROM APP.ORDERS a JOIN APP.ORDERS b USING (ID) ORDER BY ID",
        ),
        (
            "29_natural_join",
            "SELECT ID FROM APP.ORDERS a NATURAL JOIN APP.ORDERS b ORDER BY ID",
        ),
        ("31_owner_table_column", "SELECT APP.ORDERS.ID FROM ORDERS"),
        (
            "33_pseudocolumn",
            "SELECT ID FROM APP.ORDERS WHERE ORA_ROWSCN > 0",
        ),
    ] {
        let (dispatcher, state) = semantic_dispatcher();
        let result = dispatcher
            .dispatch("oracle_query", json!({"sql": sql}))
            .unwrap_or_else(|error| panic!("{issue}: {error:?}"));
        assert!(!result["rows"].as_array().expect("rows array").is_empty());
        let caller_queries = state.caller_queries.load(Ordering::SeqCst);
        assert_eq!(caller_queries, 1, "{issue}: one admitted caller read");
        let events = state.read_events.lock().expect("read events lock");
        let object_proof = events
            .iter()
            .any(|event| event.to_ascii_lowercase().contains("from sys.all_objects"));
        let fga_proof = events.iter().any(|event| {
            event
                .to_ascii_lowercase()
                .contains("from sys.all_audit_policies")
        });
        assert!(
            object_proof,
            "{issue}: exact object identity must be catalog-proven: {events:?}"
        );
        assert!(
            fga_proof,
            "{issue}: FGA proof must precede the caller read: {events:?}"
        );
        cases.push(json!({
            "case_id": format!("over_refusal_{issue}"),
            "expected": {"admitted": true, "caller_queries": 1, "object_proof": true, "fga_proof": true},
            "actual": {"admitted": true, "caller_queries": caller_queries, "object_proof": object_proof, "fga_proof": fga_proof},
        }));
    }
    write_executor_test_artifact(
        "over_refusal_28_29_31_33_admitted_with_every_relation_proven",
        &cases,
    );
}

#[test]
fn over_refusal_fix_does_not_admit_view_behind_alias() {
    let (dispatcher, state) = semantic_dispatcher();
    let error = dispatcher
        .dispatch(
            "oracle_query",
            json!({"sql": "SELECT v.ID AS ORDER_ID FROM APP.SIDE_VIEW v ORDER BY ORDER_ID"}),
        )
        .expect_err("a view behind a relation alias is not an ordinary table");
    assert_eq!(error.error_class, ErrorClass::ForbiddenStatement);
    let caller_queries = state.caller_queries.load(Ordering::SeqCst);
    assert_eq!(caller_queries, 0);
    write_executor_test_artifact(
        "over_refusal_fix_does_not_admit_view_behind_alias",
        &[json!({
            "case_id": "over_refusal_fix_does_not_admit_view_behind_alias",
            "expected": {"error_class": "ForbiddenStatement", "caller_queries": 0},
            "actual": {"error_class": format!("{:?}", error.error_class), "caller_queries": caller_queries},
        })],
    );
}

#[test]
fn over_refusal_30_32_admitted_with_every_relation_proven() {
    let mut cases = Vec::new();
    for (case_id, sql, virtual_expression, expected_probe) in [
        (
            "30_hidden_builtin_virtual_column",
            "SELECT ID FROM APP.ORDERS",
            Some("UPPER(\"LABEL\")"),
            "from sys.all_tab_cols",
        ),
        (
            "32_native_json_path",
            "SELECT j.DOC.customer.id FROM APP.ORDERS j",
            None,
            "select data_type, data_type_owner from sys.all_tab_columns",
        ),
        (
            "32_object_attribute_path",
            "SELECT e.ADDRESS.CITY FROM APP.ORDERS e",
            None,
            "from sys.all_type_attrs",
        ),
    ] {
        let (dispatcher, state) = semantic_dispatcher();
        *state
            .virtual_column_default
            .lock()
            .expect("virtual column fixture lock") = virtual_expression.map(str::to_owned);
        let result = dispatcher
            .dispatch("oracle_query", json!({"sql": sql}))
            .unwrap_or_else(|error| panic!("{case_id}: {error:?}"));
        assert!(!result["rows"].as_array().expect("rows array").is_empty());
        assert_eq!(state.caller_queries.load(Ordering::SeqCst), 1, "{case_id}");
        let events = state.read_events.lock().expect("read events lock");
        let caller_at = events
            .iter()
            .position(|event| event.contains("tool=oracle_query */"))
            .expect("exact caller SQL executed");
        let proof_before_caller = [
            "from sys.all_objects",
            "from sys.all_audit_policies",
            expected_probe,
        ]
        .into_iter()
        .all(|probe| {
            events[..caller_at]
                .iter()
                .any(|event| event.to_ascii_lowercase().contains(probe))
        });
        assert!(
            proof_before_caller,
            "{case_id}: proof must precede caller SQL: {events:?}"
        );
        if case_id == "32_native_json_path" {
            assert!(
                !events
                    .iter()
                    .any(|event| event.contains("all_json_columns")),
                "native JSON needs no text-column JSON check: {events:?}"
            );
        }
        cases.push(json!({
            "case_id": case_id,
            "expected": {"admitted": true, "caller_queries": 1, "proof_before_caller": true},
            "actual": {"admitted": true, "caller_queries": state.caller_queries.load(Ordering::SeqCst), "proof_before_caller": proof_before_caller},
        }));
    }

    let (dispatcher, state) = semantic_dispatcher();
    *state
        .virtual_column_default
        .lock()
        .expect("virtual column fixture lock") = Some("APP.CANARY_FN(\"LABEL\")".to_owned());
    let refused = dispatcher
        .dispatch("oracle_query", json!({"sql": "SELECT ID FROM APP.ORDERS"}))
        .expect_err("a hidden virtual column invoking user code must refuse");
    assert_eq!(refused.error_class, ErrorClass::ForbiddenStatement);
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0);
    let virtual_probe_seen = state
        .read_events
        .lock()
        .expect("read events lock")
        .iter()
        .any(|event| event.to_ascii_lowercase().contains("from sys.all_tab_cols"));
    assert!(
        virtual_probe_seen,
        "the user routine virtual row caused the refusal"
    );
    cases.push(json!({
        "case_id": "30_hidden_user_routine_virtual_column",
        "expected": {"error_class": "ForbiddenStatement", "caller_queries": 0, "virtual_probe_seen": true},
        "actual": {"error_class": format!("{:?}", refused.error_class), "caller_queries": state.caller_queries.load(Ordering::SeqCst), "virtual_probe_seen": virtual_probe_seen},
    }));
    write_executor_test_artifact(
        "over_refusal_30_32_admitted_with_every_relation_proven",
        &cases,
    );
}

fn assert_issue53_sample_refused(case_id: &str, table: &str) {
    let (dispatcher, state) = semantic_dispatcher();
    let error = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({"owner": "APP", "table": table, "max_rows": 2}),
        )
        .expect_err("sampling a protected relation must refuse before caller SQL");
    assert_eq!(error.error_class, ErrorClass::ForbiddenStatement);
    let caller_queries = state.caller_queries.load(Ordering::SeqCst);
    assert_eq!(caller_queries, 0);
    write_executor_test_artifact(
        case_id,
        &[json!({
            "case_id": case_id,
            "expected": {"error_class": "ForbiddenStatement", "caller_queries": 0},
            "actual": {"error_class": format!("{:?}", error.error_class), "caller_queries": caller_queries},
        })],
    );
}

#[test]
fn issue53_sample_rows_refuses_vpd_table_before_execution() {
    assert_issue53_sample_refused(
        "issue53_sample_rows_refuses_vpd_table_before_execution",
        "POLICY_TABLE",
    );
}

#[test]
fn issue53_sample_rows_refuses_view_before_execution() {
    assert_issue53_sample_refused(
        "issue53_sample_rows_refuses_view_before_execution",
        "SIDE_VIEW",
    );
}

#[test]
fn sample_rows_accepts_name_issue_40() {
    let (dispatcher, _) = semantic_dispatcher();
    let response = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({"owner": "APP", "name": "ORDERS"}),
        )
        .expect("canonical name");
    assert_eq!(response["rows"][0]["ID"], "1");
    assert!(response.get("_meta").is_none());
}

#[test]
fn describe_accepts_name_issue_40() {
    let (dispatcher, _) = semantic_dispatcher();
    let response = dispatcher
        .dispatch("oracle_describe", json!({"owner": "APP", "name": "ORDERS"}))
        .expect("canonical name");
    assert_eq!(response["owner"], "APP");
    assert_eq!(response["table"], "ORDERS");
    assert!(
        response["columns"]
            .as_array()
            .expect("described columns")
            .iter()
            .any(|column| column["COLUMN_NAME"] == "ID")
    );
    assert!(response.get("_meta").is_none());
}

#[test]
fn deprecated_object_alias_metadata_issue_40() {
    let (dispatcher, state) = semantic_dispatcher();
    let response = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({"owner": "APP", "table": "ORDERS"}),
        )
        .expect("deprecated table alias");
    assert_eq!(
        response["_meta"]["deprecations"],
        json!([{
            "argument": "table", "canonical": "name", "removal": "0.14.0",
            "note": "`table` is deprecated; use `name`. It will be removed in oraclemcp 0.14.0."
        }])
    );
    let before = state.caller_queries.load(Ordering::SeqCst);
    for table in ["ORDERS", "DIFFERENT"] {
        let error = dispatcher
            .dispatch(
                "oracle_sample_rows",
                json!({"owner": "APP", "name": "ORDERS", "table": table}),
            )
            .expect_err("both argument spellings");
        assert_eq!(error.error_class, ErrorClass::InvalidArguments);
        assert!(error.message.contains("name") && error.message.contains("table"));
        assert_eq!(state.caller_queries.load(Ordering::SeqCst), before);
    }
}

#[test]
fn fga_handler_table_refused_before_execution() {
    let (dispatcher, state) = semantic_dispatcher();
    *state.fga_handler_table.lock().expect("FGA fixture lock") = Some("ORDERS".to_owned());
    let error = dispatcher
        .dispatch("oracle_query", json!({"sql": "SELECT id FROM APP.ORDERS"}))
        .expect_err("an autonomous FGA handler must refuse before application SQL");
    assert_eq!(error.error_class, ErrorClass::ForbiddenStatement);
    assert_eq!(
        error
            .structured_reason
            .as_ref()
            .and_then(|reason| reason.offending_construct.as_deref()),
        Some("fga_handler_autonomous")
    );
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0);
}

#[test]
fn fga_handler_table_refused_for_sample_rows_and_server_reads() {
    let (dispatcher, state) = semantic_dispatcher();
    *state.fga_handler_table.lock().expect("FGA fixture lock") = Some("ORDERS".to_owned());
    let mut cases = Vec::new();
    for (tool, args) in [
        ("oracle_query", json!({"sql": "SELECT id FROM APP.ORDERS"})),
        (
            "oracle_sample_rows",
            json!({"owner": "APP", "table": "ORDERS", "max_rows": 1}),
        ),
        (
            "oracle_read_clob",
            json!({
                "owner": "APP",
                "table": "ORDERS",
                "clob_column": "LABEL",
                "pk_column": "ID",
                "pk_value": "1",
            }),
        ),
    ] {
        let error = dispatcher
            .dispatch(tool, args)
            .expect_err("an FGA handler must refuse before application SQL");
        assert_eq!(error.error_class, ErrorClass::ForbiddenStatement, "{tool}");
        assert_eq!(
            error
                .structured_reason
                .as_ref()
                .and_then(|reason| reason.offending_construct.as_deref()),
            Some("fga_handler_autonomous"),
            "{tool}: {error:?}"
        );
        assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0, "{tool}");
        cases.push(json!({
            "case_id": format!("fga_handler_{tool}_refused"),
            "expected": {"error_class": "ForbiddenStatement", "reason": "fga_handler_autonomous", "caller_queries": 0},
            "actual": {
                "error_class": format!("{:?}", error.error_class),
                "reason": error.structured_reason.as_ref().and_then(|reason| reason.offending_construct.as_deref()),
                "caller_queries": state.caller_queries.load(Ordering::SeqCst),
            },
        }));
    }
    write_executor_test_artifact(
        "fga_handler_table_refused_for_sample_rows_and_server_reads",
        &cases,
    );
}

fn assert_issue52_refused(case_id: &str, sql: &str, expected_reason: &str) {
    let (dispatcher, state) = semantic_dispatcher();
    let error = dispatcher
        .dispatch("oracle_query", json!({"sql": sql}))
        .expect_err("nested hidden dependency must refuse before caller SQL");
    assert_eq!(error.error_class, ErrorClass::ForbiddenStatement, "{sql}");
    assert!(error.message.contains(expected_reason), "{error:?}");
    let caller_queries = state.caller_queries.load(Ordering::SeqCst);
    assert_eq!(caller_queries, 0, "{sql}");
    write_executor_test_artifact(
        case_id,
        &[json!({
            "case_id": case_id,
            "expected": {"error_class": "ForbiddenStatement", "caller_queries": 0, "reason_contains": true},
            "actual": {"error_class": format!("{:?}", error.error_class), "caller_queries": caller_queries, "reason_contains": error.message.contains(expected_reason)},
        })],
    );
}

#[test]
fn issue52_exists_view_refused_before_execution() {
    assert_issue52_refused(
        "issue52_exists_view_refused_before_execution",
        "SELECT o.id FROM app.orders o WHERE EXISTS (SELECT 1 FROM app.side_view)",
        "a relation can invoke",
    );
}

#[test]
fn issue52_in_policy_table_refused_before_execution() {
    assert_issue52_refused(
        "issue52_in_policy_table_refused_before_execution",
        "SELECT o.id FROM app.orders o WHERE o.id IN (SELECT id FROM app.policy_table)",
        "a relation can invoke",
    );
}

#[test]
fn issue52_in_view_refused_before_execution() {
    assert_issue52_refused(
        "issue52_in_view_refused_before_execution",
        "SELECT o.id FROM app.orders o WHERE o.id IN (SELECT id FROM app.side_view)",
        "a relation can invoke",
    );
}

#[test]
fn issue52_qualified_inner_reference_refused_by_proof_not_by_resolution_accident() {
    assert_issue52_refused(
        "issue52_qualified_inner_reference_refused_by_proof_not_by_resolution_accident",
        "SELECT o.id FROM app.orders o WHERE EXISTS (SELECT 1 FROM app.side_view v WHERE v.id = o.id)",
        "a relation can invoke",
    );
}

#[test]
fn issue34_cte_union_all_derived_admitted_when_every_block_proven() {
    let (dispatcher, state) = semantic_dispatcher();
    let sql = "WITH q AS (SELECT id FROM app.orders UNION ALL SELECT id FROM app.orders) SELECT d.id FROM (SELECT id FROM q) d";
    let response = dispatcher
        .dispatch("oracle_query", json!({"sql": sql}))
        .expect("every block over a proven ordinary table is admitted");
    assert_eq!(response["rows"][0]["ID"], json!("1"));
    let caller_queries = state.caller_queries.load(Ordering::SeqCst);
    assert_eq!(caller_queries, 1);
    write_executor_test_artifact(
        "issue34_cte_union_all_derived_admitted_when_every_block_proven",
        &[
            json!({"case_id": "issue34_cte_union_all_derived_admitted_when_every_block_proven", "expected": {"caller_queries": 1, "first_id": "1"}, "actual": {"caller_queries": caller_queries, "first_id": response["rows"][0]["ID"]}}),
        ],
    );
}

#[test]
fn cte_shadow_of_vpd_relation_stays_local_to_its_lexical_scope() {
    let (dispatcher, state) = semantic_dispatcher();
    dispatcher
        .dispatch(
            "oracle_query",
            json!({"sql": "WITH policy_table AS (SELECT id FROM app.orders) SELECT id FROM policy_table"}),
        )
        .expect("CTE shadow over a proven table must be admitted");
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 1);
    let refusal = dispatcher
        .dispatch(
            "oracle_query",
            json!({"sql": "WITH policy_table AS (SELECT id FROM app.orders) SELECT id FROM app.policy_table"}),
        )
        .expect_err("qualified real VPD table outside CTE scope must refuse");
    assert!(matches!(
        refusal.error_class,
        ErrorClass::ForbiddenStatement | ErrorClass::OperatingLevelTooLow
    ));
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 1);
    write_executor_test_artifact(
        "cte_shadow_of_vpd_relation_stays_local_to_its_lexical_scope",
        &[
            json!({"case_id": "cte_shadow_of_vpd_relation_stays_local_to_its_lexical_scope", "expected": {"admitted_queries": 1, "real_vpd_refused": true}, "actual": {"admitted_queries": state.caller_queries.load(Ordering::SeqCst), "real_vpd_refused": refusal.error_class == ErrorClass::ForbiddenStatement}}),
        ],
    );
}

#[test]
fn served_read_gate_reports_missing_relations_and_columns_without_suggesting_escalation() {
    for (sql, expected_message) in [
        (
            "SELECT * FROM app.missing_table",
            "relation APP.MISSING_TABLE does not exist or is not visible to this principal",
        ),
        (
            "SELECT missing_column FROM app.orders",
            "column MISSING_COLUMN does not exist or is not visible to this principal",
        ),
    ] {
        let (dispatcher, state) = semantic_dispatcher();
        let error = dispatcher
            .dispatch("oracle_query", json!({"sql": sql}))
            .expect_err("a missing catalog name must refuse before caller SQL executes");

        assert_eq!(error.error_class, ErrorClass::ObjectNotFound, "{sql}");
        assert_eq!(error.message, expected_message, "{sql}");
        assert_eq!(
            error.suggested_tool.as_deref(),
            Some("oracle_schema_inspect")
        );
        assert!(
            error
                .next_steps
                .iter()
                .any(|step| step.contains("oracle_schema_inspect")),
            "missing object guidance should direct catalog discovery: {error:?}"
        );
        assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0, "{sql}");
    }
}

#[test]
fn guard_refusal_appends_only_a_redacted_classifier_proven_corpus_record() {
    let temp = tempfile::tempdir().expect("temporary corpus directory");
    let corpus_path = temp.path().join("corpus/refusals.jsonl");
    let (dispatcher, state) = semantic_dispatcher();
    let dispatcher = dispatcher.with_refusal_corpus_path(corpus_path.clone());
    let raw_refusal = "UPDATE acme_corp.customers SET token = 'hunter2' WHERE id = 42";

    let error = dispatcher
        .dispatch("oracle_query", json!({"sql": raw_refusal}))
        .expect_err("the read-only guard refuses the mutation before database I/O");

    assert_eq!(error.error_class, ErrorClass::OperatingLevelTooLow);
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0);
    let line = fs::read_to_string(corpus_path).expect("the refusal corpus was appended");
    let record = CorpusRecord::from_jsonl_line(line.trim()).expect("stored corpus record is valid");
    assert_eq!(record.refusal_class, ReasonCategory::RequiresHigherLevel);
    assert_eq!(
        record.authenticity,
        CorpusAuthenticity::UnsignedNotTamperEvident
    );
    assert!(
        record.suggested_rewrite_redacted.is_some(),
        "only the independently classifier-proven rewrite is retained"
    );
    for secret in ["hunter2", "acme_corp", "customers", ":token"] {
        assert!(
            !line.to_ascii_lowercase().contains(secret),
            "the public corpus must not persist raw secret, bind, or identifier {secret:?}: {line}"
        );
    }
}

#[test]
fn explicit_refusal_trail_opt_out_keeps_the_guard_refusal_without_a_record() {
    let temp = tempfile::tempdir().expect("temporary corpus directory");
    let corpus_path = temp.path().join("corpus/refusals.jsonl");
    let (dispatcher, state) = semantic_dispatcher();
    let dispatcher = dispatcher
        .with_refusal_corpus_path(corpus_path.clone())
        .without_refusal_corpus();

    let error = dispatcher
        .dispatch(
            "oracle_query",
            json!({"sql": "UPDATE app.orders SET state = 'closed'"}),
        )
        .expect_err("the guard refusal remains fail-closed when the observer is disabled");

    assert_eq!(error.error_class, ErrorClass::OperatingLevelTooLow);
    assert_eq!(state.caller_queries.load(Ordering::SeqCst), 0);
    assert!(
        !corpus_path.exists(),
        "operator opt-out must prevent unsigned refusal-trail writes"
    );
}

#[test]
fn read_path_handler_work_runs_under_narrowed_read_cx() {
    // A9 (finding 7): the production read path narrows the handler context to
    // `ReadPathCaps` (TIME + IO; no SPAWN / REMOTE / RANDOM) and actually USES
    // it — the cancellation checkpoint that brackets every read dispatch runs
    // under the narrowed row. This is the same call the oracle_query /
    // oracle_schema_inspect / custom-read arms make. If `dispatch_checkpoint`
    // ever stopped accepting the narrowed `Cx<ReadPathCaps>`, this would fail to
    // compile — locking the narrowing onto the production path.
    run_with_current_cx(|cx| {
        let read_cx: Cx<oraclemcp_core::ReadPathCaps> = narrow_to_read_path(cx);
        dispatch_checkpoint(&read_cx, "test.read_path.narrowed").expect("checkpoint");
        // Type-level proof: the binding is the narrowed row, not the full one.
        fn assert_read_path(_: &Cx<oraclemcp_core::ReadPathCaps>) {}
        assert_read_path(&read_cx);
    });
}

fn read_write_level() -> SessionLevelState {
    let mut level = SessionLevelState::new(OperatingLevel::ReadWrite, false);
    level
        .set_current_level(OperatingLevel::ReadWrite)
        .expect("read/write is within ceiling");
    level
}

fn ddl_level() -> SessionLevelState {
    let mut level = SessionLevelState::new(OperatingLevel::Ddl, false);
    level
        .set_current_level(OperatingLevel::Ddl)
        .expect("ddl is within ceiling");
    level
}

fn admin_level() -> SessionLevelState {
    let mut level = SessionLevelState::new(OperatingLevel::Admin, false);
    level
        .set_current_level(OperatingLevel::Admin)
        .expect("admin is within ceiling");
    level
}

fn preview_confirm(dispatcher: &OracleDispatcher, sql: &str) -> String {
    preview_confirm_with_args(dispatcher, json!({ "sql": sql, "commit": true }))
}

fn preview_confirm_with_args(dispatcher: &OracleDispatcher, args: Value) -> String {
    dispatcher
        .dispatch("oracle_preview_sql", args)
        .expect("preview")
        .pointer("/execute_confirmation/confirm")
        .and_then(Value::as_str)
        .expect("preview minted execute grant")
        .to_owned()
}

fn preview_hold_confirm(dispatcher: &OracleDispatcher, sql: &str, binds: Value) -> String {
    preview_confirm_with_args(
        dispatcher,
        json!({"sql": sql, "binds": binds, "hold": true}),
    )
}

fn catalog_generation(dispatcher: &OracleDispatcher) -> u64 {
    RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds")
        .block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            let state = dispatcher
                .state
                .lock(&cx)
                .await
                .unwrap_or_else(|_| panic!("dispatcher state lock failed"));
            state.catalog_cache.generation().0
        })
}

#[test]
fn catalog_invalidation_labels_cover_every_session_and_dictionary_mutation_class() {
    assert_eq!(
        catalog_invalidation_for_sql("DROP TABLE app.orders"),
        CatalogInvalidation::Ddl
    );
    assert_eq!(
        catalog_invalidation_for_sql("CREATE OR REPLACE SYNONYM orders FOR app.orders"),
        CatalogInvalidation::Synonym
    );
    assert_eq!(
        catalog_invalidation_for_sql("ALTER PACKAGE app.api COMPILE"),
        CatalogInvalidation::Package
    );
    assert_eq!(
        catalog_invalidation_for_sql("ALTER PROCEDURE app.run COMPILE"),
        CatalogInvalidation::Overload
    );
    assert_eq!(
        catalog_invalidation_for_sql("ALTER SESSION SET CURRENT_SCHEMA = APP"),
        CatalogInvalidation::CurrentSchema
    );
    assert_eq!(
        catalog_invalidation_for_sql("ALTER SESSION SET EDITION = blue"),
        CatalogInvalidation::Edition
    );
    assert_eq!(
        catalog_invalidation_for_sql("SET ROLE reporter"),
        CatalogInvalidation::Roles
    );
}

fn write_intent_root(name: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/dispatch-write-intent-tests")
        .join(format!("{name}-{}-{stamp}", std::process::id()))
}

fn write_intent_log(name: &str) -> Arc<WriteIntentLog> {
    Arc::new(WriteIntentLog::open(write_intent_root(name)).expect("write-intent log"))
}

fn scope_grant(scope: &str) -> ScopeGrant {
    ScopeGrant(vec![scope.to_owned()])
}

/// A driver-free mock that returns one synthetic row for any query — mirrors
/// `oraclemcp_db::query`'s `NRowMock` so the dispatch arms exercise offline.
struct OneRowMock;
#[async_trait::async_trait(?Send)]
impl OracleConnection for OneRowMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            backend: Some(OracleBackend::RustOracle),
            connection_strategy: Some("single_session".to_owned()),
            pool_open_connections: None,
            server_version: Some("23.0.0".to_owned()),
            database_role: Some("PRIMARY".to_owned()),
            open_mode: Some("READ WRITE".to_owned()),
            db_unique_name: Some("ORCL23A".to_owned()),
            service_name: Some("freepdb1".to_owned()),
            instance_name: Some("free".to_owned()),
            read_only: false,
            read_only_reason: None,
            current_schema: Some("APP".to_owned()),
            current_edition: Some("ORA$BASE".to_owned()),
            session_user: Some("APP".to_owned()),
            current_user: Some("APP".to_owned()),
            proxy_user: None,
            sid: Some("101".to_owned()),
            serial_number: Some("202".to_owned()),
            module: Some("oraclemcp-test".to_owned()),
            action: None,
            client_identifier: Some("agent".to_owned()),
            client_info: None,
            os_user: Some("operator".to_owned()),
            host: Some("workstation".to_owned()),
            machine: Some("workstation".to_owned()),
            terminal: None,
            program: Some("oraclemcp".to_owned()),
            client_driver: Some("oraclemcp-driver".to_owned()),
            server_features: None,
        })
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if sql == CatalogQueryId::GetSource.spec().sql
            && let Some(rows) =
                mock_plain_table_dictionary(CatalogQueryId::ClosureSource.spec().sql, binds)
        {
            return Ok(rows);
        }
        if let Some(rows) = mock_approval_count_rows(sql) {
            return Ok(rows);
        }
        if let Some(rows) = mock_complete_dependencies(sql, binds) {
            return Ok(rows);
        }
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        let sql_lower = sql.to_ascii_lowercase();
        if sql_lower.contains("from app.two_rows") {
            let requested_limit = match binds.first() {
                Some(OracleBind::I64(limit)) => usize::try_from(*limit).unwrap_or(0),
                _ => 0,
            };
            let fetch_limit =
                requested_limit + usize::from(sql_lower.contains("rownum <= (:1 + 1)"));
            return Ok((1..=2)
                .take(fetch_limit)
                .map(|id| OracleRow {
                    columns: vec![
                        (
                            "ID".to_owned(),
                            OracleCell::new("NUMBER", Some(id.to_string())),
                        ),
                        (
                            "LABEL".to_owned(),
                            OracleCell::new("VARCHAR2", Some(format!("row-{id}"))),
                        ),
                    ],
                })
                .collect());
        }
        if sql_lower.contains("get_system_change_number") || sql_lower.contains("timestamp_to_scn")
        {
            return Ok(vec![OracleRow {
                columns: vec![(
                    "OBSERVED_SCN".to_owned(),
                    OracleCell::new("NUMBER", Some("424242".to_owned())),
                )],
            }]);
        }
        if sql_lower.contains("from sys.all_users") {
            return Ok(vec![OracleRow {
                columns: vec![(
                    "USERNAME".to_owned(),
                    OracleCell::new("VARCHAR2", Some("APP".to_owned())),
                )],
            }]);
        }
        if sql_lower.contains("from sys.all_tab_cols")
            && sql_lower.contains("where owner = :1 and table_name = :2")
            && sql_lower.contains("order by column_id")
        {
            return Ok(match (string_bind(binds, 0), string_bind(binds, 1)) {
                (Some(_owner), Some(_table)) => vec![OracleRow {
                    columns: vec![
                        (
                            "COLUMN_NAME".to_owned(),
                            OracleCell::new("VARCHAR2", Some("EMPLOYEE_ID".to_owned())),
                        ),
                        (
                            "DATA_TYPE".to_owned(),
                            OracleCell::new("VARCHAR2", Some("NUMBER".to_owned())),
                        ),
                        (
                            "DATA_LENGTH".to_owned(),
                            OracleCell::new("NUMBER", Some("22".to_owned())),
                        ),
                        (
                            "NULLABLE".to_owned(),
                            OracleCell::new("VARCHAR2", Some("N".to_owned())),
                        ),
                        ("DATA_DEFAULT".to_owned(), OracleCell::new("VARCHAR2", None)),
                        (
                            "VIRTUAL_COLUMN".to_owned(),
                            OracleCell::new("VARCHAR2", Some("NO".to_owned())),
                        ),
                        (
                            "HIDDEN_COLUMN".to_owned(),
                            OracleCell::new("VARCHAR2", Some("NO".to_owned())),
                        ),
                        (
                            "USER_GENERATED".to_owned(),
                            OracleCell::new("VARCHAR2", Some("YES".to_owned())),
                        ),
                    ],
                }],
                _ => Vec::new(),
            });
        }
        if catalog_extract_empty_rowset(&sql_lower) {
            return Ok(Vec::new());
        }
        if sql_lower.contains("select body from ") {
            return Ok(vec![OracleRow {
                columns: vec![(
                    "BODY".to_owned(),
                    OracleCell::new("CLOB", Some("sensitive document".to_owned())),
                )],
            }]);
        }
        Ok(vec![OracleRow {
                columns: vec![
                    (
                        "OWNER".to_owned(),
                        OracleCell::new("VARCHAR2", Some("APP".to_owned())),
                    ),
                    (
                        "OBJECT_NAME".to_owned(),
                        OracleCell::new("VARCHAR2", Some("EMPLOYEES".to_owned())),
                    ),
                    (
                        "INDEX_NAME".to_owned(),
                        OracleCell::new("VARCHAR2", Some("EMP_NAME_IX".to_owned())),
                    ),
                    (
                        "TABLE_OWNER".to_owned(),
                        OracleCell::new("VARCHAR2", Some("APP".to_owned())),
                    ),
                    (
                        "TABLE_NAME".to_owned(),
                        OracleCell::new("VARCHAR2", Some("EMPLOYEES".to_owned())),
                    ),
                    (
                        "IS_UNIQUE".to_owned(),
                        OracleCell::new("VARCHAR2", Some("NO".to_owned())),
                    ),
                    (
                        "INDEX_TYPE".to_owned(),
                        OracleCell::new("VARCHAR2", Some("NORMAL".to_owned())),
                    ),
                    (
                        "TRIGGER_NAME".to_owned(),
                        OracleCell::new("VARCHAR2", Some("EMP_BIU".to_owned())),
                    ),
                    (
                        "TRIGGER_TYPE".to_owned(),
                        OracleCell::new("VARCHAR2", Some("BEFORE EACH ROW".to_owned())),
                    ),
                    (
                        "TRIGGERING_EVENT".to_owned(),
                        OracleCell::new("VARCHAR2", Some("INSERT OR UPDATE".to_owned())),
                    ),
                    (
                        "VIEW_NAME".to_owned(),
                        OracleCell::new("VARCHAR2", Some("EMP_V".to_owned())),
                    ),
                    (
                        "TEXT_VC".to_owned(),
                        OracleCell::new("VARCHAR2", Some("SELECT 1 AS ID FROM dual".to_owned())),
                    ),
                    (
                        "READ_ONLY".to_owned(),
                        OracleCell::new("VARCHAR2", Some("N".to_owned())),
                    ),
                    (
                        "OBJECT_TYPE".to_owned(),
                        OracleCell::new("VARCHAR2", Some("TABLE".to_owned())),
                    ),
                    (
                        "STATUS".to_owned(),
                        OracleCell::new("VARCHAR2", Some("VALID".to_owned())),
                    ),
                    (
                        "SCHEMA_NAME".to_owned(),
                        OracleCell::new("VARCHAR2", Some("APP".to_owned())),
                    ),
                    (
                        "OBJECT_COUNT".to_owned(),
                        OracleCell::new("NUMBER", Some("42".to_owned())),
                    ),
                    (
                        "DDL".to_owned(),
                        OracleCell::new("CLOB", Some("CREATE TABLE ...".to_owned())),
                    ),
                    (
                        "LOB_VALUE".to_owned(),
                        OracleCell::new("CLOB", Some("large text".to_owned())),
                    ),
                    (
                        "TEXT".to_owned(),
                        OracleCell::new(
                            "VARCHAR2",
                            Some(
                                "PACKAGE BODY EMP_API AS\nPROCEDURE P IS BEGIN NULL; END;\nEND EMP_API;\n"
                                    .to_owned(),
                            ),
                        ),
                    ),
                ],
            }])
    }
    async fn query_rows_named(
        &self,
        cx: &Cx,
        sql: &str,
        b: &[(String, OracleBind)],
    ) -> Result<Vec<OracleRow>, DbError> {
        assert!(
            sql.contains(":id"),
            "custom SQL should preserve named bind references: {sql}"
        );
        assert_eq!(b, &[("id".to_owned(), OracleBind::I64(7))]);
        self.query_rows(cx, sql, &[]).await
    }
    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

/// `oracle_read_clob` mock: dictionary reads delegate to [`OneRowMock`], while
/// the LOB lookup is answered deterministically. `row_present == false`
/// models a primary key with no matching row; `row_present == true` models a
/// present row whose CLOB column is genuinely NULL. These two cases must not
/// be conflated by the handler.
struct ReadClobMock {
    row_present: bool,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for ReadClobMock {
    fn backend(&self) -> OracleBackend {
        OneRowMock.backend()
    }
    async fn close(&self, cx: &Cx) -> Result<(), DbError> {
        OneRowMock.close(cx).await
    }
    async fn ping(&self, cx: &Cx) -> Result<(), DbError> {
        OneRowMock.ping(cx).await
    }
    async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        OneRowMock.describe(cx).await
    }
    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if sql.to_ascii_lowercase().contains("select body from ") {
            return Ok(if self.row_present {
                vec![OracleRow {
                    columns: vec![("BODY".to_owned(), OracleCell::new("CLOB", None))],
                }]
            } else {
                Vec::new()
            });
        }
        OneRowMock.query_rows(cx, sql, binds).await
    }
    async fn execute(&self, cx: &Cx, sql: &str, binds: &[OracleBind]) -> Result<u64, DbError> {
        OneRowMock.execute(cx, sql, binds).await
    }
    async fn commit(&self, cx: &Cx) -> Result<(), DbError> {
        OneRowMock.commit(cx).await
    }
    async fn rollback(&self, cx: &Cx) -> Result<(), DbError> {
        OneRowMock.rollback(cx).await
    }
}

#[test]
fn read_clob_missing_pk_is_object_not_found() {
    let dispatcher = OracleDispatcher::new(Box::new(ReadClobMock { row_present: false }));
    let error = dispatcher
        .dispatch(
            "oracle_read_clob",
            json!({
                "owner": "APP",
                "table": "DOCS",
                "clob_column": "BODY",
                "pk_column": "ID",
                "pk_value": "999"
            }),
        )
        .expect_err("a missing primary key must not return an empty success");
    assert_eq!(error.error_class, ErrorClass::ObjectNotFound, "{error:?}");
    assert!(error.message.contains("APP.DOCS"), "{error:?}");
    assert!(error.message.contains("ID"), "{error:?}");
    assert!(error.message.contains("999"), "{error:?}");
}

#[test]
fn read_clob_null_value_on_existing_row_succeeds() {
    let dispatcher = OracleDispatcher::new(Box::new(ReadClobMock { row_present: true }));
    let out = dispatcher
        .dispatch(
            "oracle_read_clob",
            json!({
                "owner": "APP",
                "table": "DOCS",
                "clob_column": "BODY",
                "pk_column": "ID",
                "pk_value": "42"
            }),
        )
        .expect("a present row with a NULL CLOB is a successful read");
    assert_eq!(out["row_count"], json!(1), "{out}");
    assert_eq!(out["rows"], json!([{ "BODY": null }]), "{out}");
    assert!(out["clob"]["value"].is_null(), "{out}");
    assert_eq!(out["clob"]["owner"], json!("APP"), "{out}");
    assert_eq!(out["clob"]["pk_column"], json!("ID"), "{out}");
}

#[derive(Default)]
struct DescribeCatalogState {
    calls: Mutex<Vec<(String, Vec<OracleBind>)>>,
}

/// A dictionary-only mock for `oracle_describe` contract tests. It returns the
/// configured column rows and records the bound identifier values exactly.
struct DescribeCatalogMock {
    state: Arc<DescribeCatalogState>,
    columns: Vec<OracleRow>,
    view_exists: bool,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for DescribeCatalogMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.state
            .calls
            .lock()
            .expect("describe catalog call mutex")
            .push((sql.to_owned(), binds.to_vec()));
        let sql = sql.to_ascii_lowercase();
        if sql.contains("from sys.all_views") {
            if self.view_exists {
                Ok(vec![OracleRow {
                    columns: vec![
                        (
                            "OWNER".to_owned(),
                            OracleCell::new("VARCHAR2", Some("APP".to_owned())),
                        ),
                        (
                            "VIEW_NAME".to_owned(),
                            OracleCell::new("VARCHAR2", Some("V".to_owned())),
                        ),
                        (
                            "TEXT_LENGTH".to_owned(),
                            OracleCell::new("NUMBER", Some("8".to_owned())),
                        ),
                        (
                            "TEXT".to_owned(),
                            OracleCell::new("CLOB", Some("SELECT 1".to_owned())),
                        ),
                    ],
                }])
            } else {
                Ok(Vec::new())
            }
        } else if sql.contains("from sys.all_tab_cols") {
            Ok(self.columns.clone())
        } else {
            Ok(Vec::new())
        }
    }

    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

fn catalog_extract_empty_rowset(sql_lower: &str) -> bool {
    [
        "from sys.all_tab_cols",
        "from sys.all_constraints",
        "from sys.all_synonyms",
        "from sys.all_procedures",
        "from sys.all_arguments",
        "from sys.all_mviews",
        "from sys.all_sequences",
        "from sys.all_type_attrs",
        "from sys.all_tab_privs",
        "from sys.all_db_links",
        "from sys.all_tab_comments",
        "from sys.all_col_comments",
        "from sys.all_editions",
        "from sys.all_editioning_views",
        "from sys.all_policies",
        "from sys.all_associations",
        "from lbacsys.all_sa_table_policies",
        "from lbacsys.all_sa_schema_policies",
        "from sys.all_xs_applied_policies",
        "from sys.redaction_policies",
        "from sys.all_operators",
        "from sys.all_dependencies",
        "from sys.all_plsql_object_settings",
        "from sys.all_identifiers",
    ]
    .iter()
    .any(|needle| sql_lower.contains(needle))
}

struct LabeledMock {
    label: &'static str,
    strategy: &'static str,
    counts: Arc<TouchCounts>,
}

impl LabeledMock {
    fn new(label: &'static str, strategy: &'static str, counts: Arc<TouchCounts>) -> Self {
        Self {
            label,
            strategy,
            counts,
        }
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for LabeledMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        self.counts.ping.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.counts.describe.fetch_add(1, Ordering::SeqCst);
        Ok(OracleConnectionInfo {
            backend: Some(OracleBackend::RustOracle),
            connection_strategy: Some(self.strategy.to_owned()),
            pool_open_connections: (self.strategy == "stateless_metadata_pool").then_some(1),
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        self.counts.query.fetch_add(1, Ordering::SeqCst);
        let sql_lower = sql.to_ascii_lowercase();
        if sql_lower.contains("get_system_change_number") || sql_lower.contains("timestamp_to_scn")
        {
            return Ok(vec![OracleRow {
                columns: vec![(
                    "OBSERVED_SCN".to_owned(),
                    OracleCell::new("NUMBER", Some("424242".to_owned())),
                )],
            }]);
        }
        if catalog_extract_empty_rowset(&sql_lower) {
            return Ok(Vec::new());
        }
        let column = if sql.to_ascii_lowercase().contains("all_objects") {
            "SCHEMA_NAME"
        } else {
            "LABEL"
        };
        Ok(vec![OracleRow {
            columns: vec![(
                column.to_owned(),
                OracleCell::new("VARCHAR2", Some(self.label.to_owned())),
            )],
        }])
    }

    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        self.counts.execute.fetch_add(1, Ordering::SeqCst);
        Ok(1)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        self.counts.commit.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        self.counts.rollback.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        self.counts.close.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct SourceLookupMock;
#[async_trait::async_trait(?Send)]
impl OracleConnection for SourceLookupMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            backend: Some(OracleBackend::RustOracle),
            database_role: Some("PRIMARY".to_owned()),
            open_mode: Some("READ WRITE".to_owned()),
            db_unique_name: Some("ORCL23A".to_owned()),
            service_name: Some("freepdb1".to_owned()),
            instance_name: Some("free".to_owned()),
            current_schema: Some("APP".to_owned()),
            session_user: Some("APP".to_owned()),
            current_user: Some("APP".to_owned()),
            proxy_user: Some("MCP_PROXY".to_owned()),
            sid: Some("101".to_owned()),
            serial_number: Some("202".to_owned()),
            module: Some("oraclemcp-test".to_owned()),
            action: Some("execute".to_owned()),
            client_identifier: Some("oauth-subject".to_owned()),
            ..Default::default()
        })
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if let Some(rows) = mock_complete_dependencies(sql, binds) {
            return Ok(rows);
        }
        if sql == CatalogQueryId::GetDdl.spec().sql {
            let name = string_bind(binds, 1).unwrap_or("EMP_V");
            let owner = string_bind(binds, 2).unwrap_or("APP");
            let ddl = format!("CREATE OR REPLACE VIEW {owner}.{name} AS SELECT 1 N FROM SYS.DUAL");
            return Ok(vec![semantic_row(&[
                ("DDL", Some(&ddl)),
                ("DDL_LENGTH", Some(&ddl.len().to_string())),
            ])]);
        }
        if sql == CatalogQueryId::GetSource.spec().sql
            && !matches!(string_bind(binds, 2), Some("PACKAGE BODY" | "TYPE BODY"))
            && let Some(rows) =
                mock_plain_table_dictionary(CatalogQueryId::ClosureSource.spec().sql, binds)
        {
            return Ok(rows);
        }
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        if sql.contains("SELECT type") {
            return Ok(vec![
                OracleRow {
                    columns: vec![(
                        "TYPE".to_owned(),
                        OracleCell::new("VARCHAR2", Some("PACKAGE".to_owned())),
                    )],
                },
                OracleRow {
                    columns: vec![(
                        "TYPE".to_owned(),
                        OracleCell::new("VARCHAR2", Some("PACKAGE BODY".to_owned())),
                    )],
                },
            ]);
        }

        let is_type_body = binds
            .iter()
            .any(|bind| matches!(bind, OracleBind::String(value) if value == "TYPE BODY"));
        let source = if is_type_body {
            "TYPE BODY EMPLOYEE_T AS\nMEMBER PROCEDURE P IS BEGIN NULL; END P;\nEND EMPLOYEE_T;\n"
        } else {
            "PACKAGE BODY EMP_API AS\nPROCEDURE P IS BEGIN NULL; END;\nEND EMP_API;\n"
        };
        Ok(vec![OracleRow {
            columns: vec![(
                "TEXT".to_owned(),
                OracleCell::new("VARCHAR2", Some(source.to_owned())),
            )],
        }])
    }
    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

struct RangeSourceMock;
#[async_trait::async_trait(?Send)]
impl OracleConnection for RangeSourceMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if sql.contains("SELECT type") {
            return Ok(vec![OracleRow {
                columns: vec![(
                    "TYPE".to_owned(),
                    OracleCell::new("VARCHAR2", Some("PACKAGE".to_owned())),
                )],
            }]);
        }

        // The range statement spends one placeholder per OCCURRENCE, so each
        // bound arrives twice: [owner, name, type, from, from, to, to]. This
        // mock stood in for Oracle and previously read 3 and 4 as from/to,
        // which silently made `to` a second copy of `from`. Assert the pairing
        // rather than just indexing past it — a stand-in that accepts a bind
        // vector the real server would reject with ORA-01008 is worse than no
        // stand-in, because it reports success.
        assert_eq!(
            binds.len(),
            7,
            "range source read binds one value per placeholder occurrence",
        );
        assert_eq!(
            binds.get(3),
            binds.get(4),
            "the from bound is supplied twice"
        );
        assert_eq!(binds.get(5), binds.get(6), "the to bound is supplied twice");
        let from_line = match binds.get(3) {
            Some(OracleBind::I64(line)) => *line as usize,
            _ => 1,
        };
        let to_line = match binds.get(5) {
            Some(OracleBind::I64(line)) => *line as usize,
            _ => usize::MAX,
        };
        // Lines 40-42 so a request for 40..=48 is a PARTIAL hit: the fixture must
        // exercise the case where fewer lines come back than were asked for,
        // which is exactly what `range.returned` has to disclose. A fixture whose
        // lines sat outside every requested range made the valid-range case
        // refuse and the test could never have passed.
        Ok(
            [(40_usize, "first\\n"), (41, "second\\n"), (42, "third\\n")]
                .into_iter()
                .filter(|(line, _)| *line >= from_line && *line <= to_line)
                .map(|(line, text)| OracleRow {
                    columns: vec![
                        (
                            "LINE".to_owned(),
                            OracleCell::new("NUMBER", Some(line.to_string())),
                        ),
                        (
                            "TEXT".to_owned(),
                            OracleCell::new("VARCHAR2", Some(text.to_owned())),
                        ),
                    ],
                })
                .collect(),
        )
    }

    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

/// A mock whose every query fails with a classifiable ORA- error, so we can
/// assert DbError -> ErrorEnvelope mapping end to end.
struct FailingMock;
#[async_trait::async_trait(?Send)]
impl OracleConnection for FailingMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo::default())
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        Err(DbError::Query(
            "ORA-00942: table or view does not exist".to_owned(),
        ))
    }
    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        Err(DbError::Execute(
            "ORA-00942: table or view does not exist".to_owned(),
        ))
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

/// A mock that lets semantic dictionary resolution and DBMS_FLASHBACK
/// enable/disable calls succeed, then fails the protected read with a supplied
/// Oracle flashback error. This pins the DB-layer typed refusal all the way out
/// to MCP tool envelopes.
struct FlashbackFailingMock {
    message: &'static str,
}
#[async_trait::async_trait(?Send)]
impl OracleConnection for FlashbackFailingMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        Err(DbError::Query(self.message.to_owned()))
    }
    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

struct DescribeFailingMock;
#[async_trait::async_trait(?Send)]
impl OracleConnection for DescribeFailingMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Err(DbError::BackendNotCompiled {
            backend: OracleBackend::RustOracle,
        })
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Err(DbError::BackendNotCompiled {
            backend: OracleBackend::RustOracle,
        })
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        _sql: &str,
        _b: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        Err(DbError::BackendNotCompiled {
            backend: OracleBackend::RustOracle,
        })
    }
    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        Err(DbError::BackendNotCompiled {
            backend: OracleBackend::RustOracle,
        })
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Err(DbError::BackendNotCompiled {
            backend: OracleBackend::RustOracle,
        })
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Err(DbError::BackendNotCompiled {
            backend: OracleBackend::RustOracle,
        })
    }
}

struct PingFailingMock {
    pings: Arc<AtomicUsize>,
    describes: Arc<AtomicUsize>,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for PingFailingMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        self.pings.fetch_add(1, Ordering::SeqCst);
        Err(DbError::ConnectionLost(
            "ORA-03135: connection lost contact".to_owned(),
        ))
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.describes.fetch_add(1, Ordering::SeqCst);
        panic!("connection_info must not describe after its liveness round trip failed")
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        _sql: &str,
        _binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        Ok(Vec::new())
    }

    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

type ImpactCatalogReads = std::collections::BTreeMap<&'static str, Result<Vec<OracleRow>, DbError>>;

struct ExecState {
    conditional_ddl_server_version: Mutex<Option<String>>,
    create_target_dba_binds: Mutex<Vec<Vec<OracleBind>>>,
    impact_schema_epoch: AtomicUsize,
    impact_catalog_reads: Mutex<ImpactCatalogReads>,
    mutation_catalog_unreadable: AtomicBool,
    writes_at_query_count: Mutex<Vec<(&'static str, usize)>>,
    impact_count: Mutex<Option<u64>>,
    impact_count_text: Mutex<Option<String>>,
    impact_read_error: Mutex<Option<DbError>>,
    impact_scn_error: Mutex<Option<(bool, DbError)>>,
    /// Models a session killed by the DBA: every later round trip fails.
    wire_lost: AtomicBool,
    executed: Mutex<Vec<(String, Vec<OracleBind>)>>,
    /// Every read that actually reached Oracle. A row-level policy is only
    /// enforced if its predicate is in the SQL the database sees.
    queried: Mutex<Vec<String>>,
    execute_error: Mutex<Option<DbError>>,
    explain_display_error: AtomicBool,
    explain_read_only_transaction_error: AtomicBool,
    diagnostics: Mutex<Vec<OracleRow>>,
    dbms_output: Mutex<DbmsOutput>,
    describe_calls: AtomicUsize,
    cancel_on_describe: AtomicUsize,
    describe_error: Mutex<Option<DbError>>,
    describe_pending: AtomicUsize,
    dbms_output_enable_error: Mutex<Option<DbError>>,
    dbms_output_error: Mutex<Option<DbError>>,
    dbms_output_enabled: AtomicUsize,
    dbms_output_limits: Mutex<Vec<(usize, usize)>>,
    current_call_timeout: Mutex<Option<Duration>>,
    call_timeout_sets: Mutex<Vec<Option<Duration>>>,
    cancel_on_commit: AtomicUsize,
    cancel_on_rollback: AtomicUsize,
    rollback_error: Mutex<Option<DbError>>,
    cancel_on_execute: AtomicUsize,
    commits: AtomicUsize,
    rollbacks: AtomicUsize,
}

impl Default for ExecState {
    fn default() -> Self {
        Self {
            conditional_ddl_server_version: Mutex::default(),
            create_target_dba_binds: Mutex::default(),
            impact_schema_epoch: Default::default(),
            impact_catalog_reads: Default::default(),
            mutation_catalog_unreadable: Default::default(),
            writes_at_query_count: Default::default(),
            impact_count: Mutex::new(Some(0)),
            impact_count_text: Mutex::default(),
            impact_read_error: Default::default(),
            impact_scn_error: Default::default(),
            wire_lost: Default::default(),
            executed: Default::default(),
            queried: Default::default(),
            execute_error: Default::default(),
            explain_display_error: Default::default(),
            explain_read_only_transaction_error: Default::default(),
            diagnostics: Default::default(),
            dbms_output: Default::default(),
            describe_calls: Default::default(),
            cancel_on_describe: Default::default(),
            describe_error: Default::default(),
            describe_pending: Default::default(),
            dbms_output_enable_error: Default::default(),
            dbms_output_error: Default::default(),
            dbms_output_enabled: Default::default(),
            dbms_output_limits: Default::default(),
            current_call_timeout: Default::default(),
            call_timeout_sets: Default::default(),
            cancel_on_commit: Default::default(),
            cancel_on_rollback: Default::default(),
            rollback_error: Default::default(),
            cancel_on_execute: Default::default(),
            commits: Default::default(),
            rollbacks: Default::default(),
        }
    }
}

struct ExecRecordingMock {
    state: Arc<ExecState>,
    rows_affected: u64,
}

/// D2's narrow live-model: the dictionary answers the one-child probe and the
/// executor records whether a CREATE/DROP could ever reach Oracle.
#[derive(Default)]
struct EditionLifecycleState {
    child_already_exists: AtomicBool,
    create_preflight_barrier: Mutex<Option<Arc<Barrier>>>,
    queries: Mutex<Vec<(String, Vec<OracleBind>)>>,
    executed: Mutex<Vec<String>>,
    commits: AtomicUsize,
}

fn assert_edition_reads(queries: &[(String, Vec<OracleBind>)], destinations: usize, other: usize) {
    let identity = queries
        .iter()
        .filter(|(sql, _)| sql == CatalogQueryId::ExecutionIdentity.spec().sql)
        .count();
    assert_eq!((identity, queries.len() - identity), (destinations, other));
}

struct EditionLifecycleMock {
    state: Arc<EditionLifecycleState>,
}

struct CancelAfterExecuteMock {
    state: Arc<ExecState>,
}

struct CommitInDoubtMock {
    state: Arc<ExecState>,
}

struct IntentObservingExecMock {
    state: Arc<ExecState>,
    intents: Arc<WriteIntentLog>,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for CancelAfterExecuteMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            backend: Some(OracleBackend::RustOracle),
            database_role: Some("PRIMARY".to_owned()),
            open_mode: Some("READ WRITE".to_owned()),
            db_unique_name: Some("ORCL23A".to_owned()),
            service_name: Some("freepdb1".to_owned()),
            instance_name: Some("free".to_owned()),
            current_schema: Some("APP".to_owned()),
            session_user: Some("APP".to_owned()),
            current_user: Some("APP".to_owned()),
            proxy_user: Some("MCP_PROXY".to_owned()),
            sid: Some("101".to_owned()),
            serial_number: Some("202".to_owned()),
            module: Some("oraclemcp-test".to_owned()),
            action: Some("execute".to_owned()),
            client_identifier: Some("oauth-subject".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        ExecRecordingMock::new(Arc::clone(&self.state))
            .query_rows(cx, sql, binds)
            .await
    }

    async fn execute(&self, cx: &Cx, sql: &str, b: &[OracleBind]) -> Result<u64, DbError> {
        self.state
            .executed
            .lock()
            .expect("exec mutex")
            .push((sql.to_owned(), b.to_vec()));
        cx.set_cancel_requested(true);
        Err(DbError::Cancelled(
            "test cancellation after execute".to_owned(),
        ))
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        self.state.commits.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        self.state.rollbacks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

impl ExecRecordingMock {
    fn new(state: Arc<ExecState>) -> Self {
        Self {
            state,
            rows_affected: 3,
        }
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for EditionLifecycleMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.state
            .queries
            .lock()
            .expect("edition query mutex")
            .push((sql.to_owned(), binds.to_vec()));
        let lower_sql = sql.to_ascii_lowercase();
        if sql == CatalogQueryId::ExecutionIdentity.spec().sql
            || sql == CatalogQueryId::PdbIdentity.spec().sql
        {
            return Ok(vec![action_envelope::execution_identity_row(
                "424242", "9001", "free", "1",
            )]);
        }
        if lower_sql.contains("from sys.all_editions") {
            // Snapshot the Oracle dictionary answer before the optional test
            // barrier. This models two independent services that both observe
            // the same empty parent at preflight, then race at CREATE.
            let child_already_exists = self.state.child_already_exists.load(Ordering::SeqCst);
            let barrier = self
                .state
                .create_preflight_barrier
                .lock()
                .expect("edition race barrier mutex")
                .clone();
            if let Some(barrier) = barrier {
                barrier.wait();
            }
            if child_already_exists {
                return Ok(vec![semantic_row(&[(
                    "EDITION_NAME",
                    Some("APP_RELEASE_CURRENT"),
                )])]);
            }
        }
        Ok(Vec::new())
    }

    async fn execute(&self, _cx: &Cx, sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        self.state
            .executed
            .lock()
            .expect("edition execute mutex")
            .push(sql.to_owned());
        if sql.to_ascii_uppercase().contains("CREATE EDITION")
            && self.state.child_already_exists.swap(true, Ordering::SeqCst)
        {
            return Err(DbError::ServerExecute(
                "ORA-38807: implementation restriction: cannot create more than one child edition"
                    .to_owned(),
            ));
        }
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        self.state.commits.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

fn edition_lifecycle_dispatcher(state: Arc<EditionLifecycleState>) -> OracleDispatcher {
    OracleDispatcher::new_with_profile_level(
        Box::new(EditionLifecycleMock { state }),
        Some("d2-edition-test".to_owned()),
        ddl_level(),
    )
}

fn execute_confirmed_edition_sql(
    dispatcher: &OracleDispatcher,
    sql: &str,
) -> Result<Value, ErrorEnvelope> {
    let confirm = preview_confirm(dispatcher, sql);
    dispatcher.dispatch(
        "oracle_execute",
        json!({ "sql": sql, "commit": true, "confirm": confirm }),
    )
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for IntentObservingExecMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            backend: Some(OracleBackend::RustOracle),
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        ExecRecordingMock::new(Arc::clone(&self.state))
            .query_rows(cx, sql, binds)
            .await
    }

    async fn execute(&self, _cx: &Cx, sql: &str, b: &[OracleBind]) -> Result<u64, DbError> {
        let unresolved = self.intents.unresolved().expect("intent snapshot");
        assert_eq!(
            unresolved.len(),
            1,
            "pending write intent must be durable before DB execute"
        );
        assert_eq!(unresolved[0].tool, "oracle_execute");
        assert_eq!(unresolved[0].subject, "process:stdio");
        assert_eq!(unresolved[0].lane, "process");
        assert!(unresolved[0].sql_sha256.starts_with("sha256:"));
        self.state
            .executed
            .lock()
            .expect("exec mutex")
            .push((sql.to_owned(), b.to_vec()));
        Ok(3)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        self.state.commits.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        self.state.rollbacks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for CommitInDoubtMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            backend: Some(OracleBackend::RustOracle),
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        ExecRecordingMock::new(Arc::clone(&self.state))
            .query_rows(cx, sql, binds)
            .await
    }

    async fn execute(&self, _cx: &Cx, sql: &str, b: &[OracleBind]) -> Result<u64, DbError> {
        self.state
            .executed
            .lock()
            .expect("exec mutex")
            .push((sql.to_owned(), b.to_vec()));
        Ok(3)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        self.state.commits.fetch_add(1, Ordering::SeqCst);
        Err(DbError::Execute(
            "DPY-4011: commit response lost".to_owned(),
        ))
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        self.state.rollbacks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for ExecRecordingMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.state.describe_calls.fetch_add(1, Ordering::SeqCst);
        if self.state.wire_lost.load(Ordering::SeqCst) {
            return Err(killed_wire());
        }
        if self.state.describe_pending.load(Ordering::SeqCst) != 0 {
            return std::future::pending().await;
        }
        if let Some(err) = self
            .state
            .describe_error
            .lock()
            .expect("describe error mutex")
            .clone()
        {
            return Err(err);
        }
        if self.state.cancel_on_describe.load(Ordering::SeqCst) != 0 {
            cx.set_cancel_requested(true);
        }
        Ok(OracleConnectionInfo {
            backend: Some(OracleBackend::RustOracle),
            database_role: Some("PRIMARY".to_owned()),
            open_mode: Some("READ WRITE".to_owned()),
            db_unique_name: Some("ORCL23A".to_owned()),
            service_name: Some("freepdb1".to_owned()),
            instance_name: Some("free".to_owned()),
            server_version: self
                .state
                .conditional_ddl_server_version
                .lock()
                .unwrap()
                .clone(),
            current_schema: Some("APP".to_owned()),
            session_user: Some("APP".to_owned()),
            current_user: Some("APP".to_owned()),
            proxy_user: Some("MCP_PROXY".to_owned()),
            sid: Some("101".to_owned()),
            serial_number: Some("202".to_owned()),
            module: Some("oraclemcp-test".to_owned()),
            action: Some("execute".to_owned()),
            client_identifier: Some("oauth-subject".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.state
            .queried
            .lock()
            .expect("query mutex")
            .push(sql.to_owned());
        if self.state.wire_lost.load(Ordering::SeqCst) {
            return Err(killed_wire());
        }
        if sql == CatalogQueryId::CreateTargetDbaObject.spec().sql {
            self.state
                .create_target_dba_binds
                .lock()
                .unwrap()
                .push(binds.to_vec());
        }
        if let Some(result) = self.state.impact_catalog_reads.lock().unwrap().get(sql) {
            return result.clone();
        }
        if sql == CatalogQueryId::SessionContext.spec().sql
            && self.state.impact_schema_epoch.load(Ordering::SeqCst) != 0
        {
            return Ok(vec![semantic_row(&[
                ("SESSION_USER", Some("APP")),
                ("CURRENT_SCHEMA", Some("APP_DRIFT")),
                ("EDITION_NAME", Some("ORA$BASE")),
            ])]);
        }
        if sql.to_ascii_lowercase().contains("dbms_xplan.display")
            && self.state.explain_display_error.load(Ordering::SeqCst)
        {
            return Err(DbError::ServerQuery(
                "ORA-00942: diagnostic plan display unavailable".to_owned(),
            ));
        }
        if sql == CatalogQueryId::MutationTriggers.spec().sql
            && self
                .state
                .mutation_catalog_unreadable
                .load(Ordering::SeqCst)
        {
            return Err(DbError::Query(
                "ORA-00942: synthetic trigger catalog unavailable".into(),
            ));
        }
        if let Some(count) = *self.state.impact_count.lock().unwrap() {
            if sql == CatalogQueryId::CurrentScn.spec().sql {
                if let Some((after_count, error)) =
                    self.state.impact_scn_error.lock().unwrap().as_ref()
                {
                    let count_read = self.state.queried.lock().unwrap().iter().any(|sql| {
                        sql.contains("impact_probe")
                            && sql.to_ascii_uppercase().contains("SELECT COUNT(*)")
                    });
                    if !after_count || count_read {
                        return Err(error.clone());
                    }
                }
                return Ok(vec![semantic_row(&[("OBSERVED_SCN", Some("424242"))])]);
            }
            if sql.to_ascii_uppercase().contains("SELECT COUNT(*)") && sql.contains("impact_probe")
            {
                if let Some(error) = self.state.impact_read_error.lock().unwrap().as_ref() {
                    return Err(error.clone());
                }
                let value = self
                    .state
                    .impact_count_text
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| count.to_string());
                return Ok(vec![OracleRow {
                    columns: vec![("COUNT(*)".into(), OracleCell::new("NUMBER", Some(value)))],
                }]);
            }
        }
        if let Some(rows) = mock_complete_dependencies(sql, binds) {
            return Ok(rows);
        }
        if sql == CatalogQueryId::GetSource.spec().sql && string_bind(binds, 2) == Some("TYPE BODY")
        {
            return Ok(mock_plain_table_dictionary(
                CatalogQueryId::ClosureSource.spec().sql,
                binds,
            )
            .unwrap_or_default());
        }
        if sql == CatalogQueryId::GetSource.spec().sql
            && !matches!(string_bind(binds, 2), Some("PACKAGE BODY" | "TYPE BODY"))
            && let Some(rows) =
                mock_plain_table_dictionary(CatalogQueryId::ClosureSource.spec().sql, binds)
        {
            return Ok(rows);
        }
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        let sql_lc = sql.to_ascii_lowercase();
        if sql_lc.contains("from sys.all_errors") {
            return Ok(self
                .state
                .diagnostics
                .lock()
                .expect("diagnostics mutex")
                .clone());
        }
        if sql_lc.contains("from sys.all_source") {
            return Ok(vec![OracleRow {
                    columns: vec![(
                        "TEXT".to_owned(),
                        OracleCell::new(
                            "VARCHAR2",
                            Some(
                                "PACKAGE BODY EMP_API AS\nPROCEDURE P IS BEGIN NULL; END;\nEND EMP_API;\n"
                                    .to_owned(),
                            ),
                        ),
                    )],
                }]);
        }
        Ok(Vec::new())
    }

    async fn execute(&self, cx: &Cx, sql: &str, b: &[OracleBind]) -> Result<u64, DbError> {
        self.state
            .executed
            .lock()
            .expect("exec mutex")
            .push((sql.to_owned(), b.to_vec()));
        self.state
            .writes_at_query_count
            .lock()
            .unwrap()
            .push(("execute", self.state.queried.lock().unwrap().len()));
        if sql.starts_with("EXPLAIN PLAN")
            && self
                .state
                .explain_read_only_transaction_error
                .load(Ordering::SeqCst)
        {
            return Err(DbError::ServerExecute(
                "ORA-01456: may not perform a DDL, commit or rollback inside a READ ONLY transaction"
                    .to_owned(),
            ));
        }
        if let Some(error) = self
            .state
            .execute_error
            .lock()
            .expect("execute error mutex")
            .clone()
        {
            return Err(error);
        }
        if self.state.cancel_on_execute.load(Ordering::SeqCst) != 0 {
            cx.set_cancel_requested(true);
        }
        Ok(self.rows_affected)
    }

    fn call_timeout(&self) -> Result<Option<Duration>, DbError> {
        Ok(*self
            .state
            .current_call_timeout
            .lock()
            .expect("timeout mutex"))
    }

    fn set_call_timeout(&self, timeout: Option<Duration>) -> Result<(), DbError> {
        *self
            .state
            .current_call_timeout
            .lock()
            .expect("timeout mutex") = timeout;
        self.state
            .call_timeout_sets
            .lock()
            .expect("timeout sets mutex")
            .push(timeout);
        Ok(())
    }

    async fn enable_dbms_output(
        &self,
        _cx: &Cx,
        _buffer_bytes: Option<u32>,
    ) -> Result<(), DbError> {
        self.state
            .dbms_output_enabled
            .fetch_add(1, Ordering::SeqCst);
        if let Some(err) = self
            .state
            .dbms_output_enable_error
            .lock()
            .expect("DBMS_OUTPUT enable error mutex")
            .clone()
        {
            return Err(err);
        }
        Ok(())
    }

    async fn read_dbms_output(
        &self,
        _cx: &Cx,
        max_lines: usize,
        max_chars: usize,
    ) -> Result<DbmsOutput, DbError> {
        self.state
            .dbms_output_limits
            .lock()
            .expect("output limits mutex")
            .push((max_lines, max_chars));
        if let Some(err) = self
            .state
            .dbms_output_error
            .lock()
            .expect("output error mutex")
            .clone()
        {
            return Err(err);
        }
        Ok(self.state.dbms_output.lock().expect("output mutex").clone())
    }

    async fn commit(&self, cx: &Cx) -> Result<(), DbError> {
        self.state.commits.fetch_add(1, Ordering::SeqCst);
        self.state
            .writes_at_query_count
            .lock()
            .unwrap()
            .push(("commit", self.state.queried.lock().unwrap().len()));
        if self.state.cancel_on_commit.load(Ordering::SeqCst) != 0 {
            cx.set_cancel_requested(true);
        }
        Ok(())
    }

    async fn rollback(&self, cx: &Cx) -> Result<(), DbError> {
        self.state.rollbacks.fetch_add(1, Ordering::SeqCst);
        if let Some(error) = self
            .state
            .rollback_error
            .lock()
            .expect("rollback error mutex")
            .clone()
        {
            return Err(error);
        }
        if self.state.cancel_on_rollback.load(Ordering::SeqCst) != 0 {
            cx.set_cancel_requested(true);
        }
        Ok(())
    }
}

#[cfg(feature = "plsql-intelligence")]
fn diagnostic_row(attribute: &str, text: &str) -> OracleRow {
    OracleRow {
        columns: vec![
            (
                "NAME".to_owned(),
                OracleCell::new("VARCHAR2", Some("EMP_API".to_owned())),
            ),
            (
                "TYPE".to_owned(),
                OracleCell::new("VARCHAR2", Some("PACKAGE".to_owned())),
            ),
            (
                "LINE".to_owned(),
                OracleCell::new("NUMBER", Some("7".to_owned())),
            ),
            (
                "POSITION".to_owned(),
                OracleCell::new("NUMBER", Some("3".to_owned())),
            ),
            (
                "TEXT".to_owned(),
                OracleCell::new("VARCHAR2", Some(text.to_owned())),
            ),
            (
                "ATTRIBUTE".to_owned(),
                OracleCell::new("VARCHAR2", Some(attribute.to_owned())),
            ),
        ],
    }
}

/// Minimal valid args for a given tool name (matches the registry schemas).
fn args_for(name: &str) -> Value {
    match name {
        "oracle_list_profiles" => json!({}),
        "oracle_connection_info" => json!({}),
        "oracle_switch_profile" => json!({ "profile": "other" }),
        "oracle_set_session_level" => json!({ "action": "status" }),
        "oracle_query" => {
            json!({ "sql": "SELECT o.id FROM app.orders o WHERE o.id = :1", "binds": [100] })
        }
        "oracle_diff" => json!({ "sql": "SELECT 1 AS id FROM dual", "scn_a": 1, "scn_b": 2 }),
        "oracle_list_schemas" => json!({ "name_like": "APP%", "limit": 10 }),
        "oracle_schema_inspect" => json!({ "owner": "HR" }),
        "oracle_search_objects" => json!({ "owner": "HR", "detail_level": "names" }),
        "oracle_orient" => json!({ "owner": "HR" }),
        "oracle_describe" => json!({ "owner": "HR", "table": "EMPLOYEES" }),
        "oracle_describe_index" => json!({ "owner": "HR", "name": "EMP_NAME_IX" }),
        "oracle_describe_trigger" => json!({ "owner": "HR", "name": "EMP_BIU" }),
        "oracle_describe_view" => json!({ "owner": "HR", "name": "EMP_DETAILS_VIEW" }),
        "oracle_get_ddl" => {
            json!({ "object_type": "TABLE", "owner": "HR", "name": "EMPLOYEES" })
        }
        "oracle_get_source" => {
            json!({ "object_type": "PACKAGE", "owner": "HR", "name": "EMP_API" })
        }
        "oracle_sample_rows" => json!({ "owner": "HR", "table": "EMPLOYEES" }),
        "oracle_read_clob" => {
            json!({ "owner": "HR", "table": "DOCS", "clob_column": "BODY", "pk_column": "ID", "pk_value": "42" })
        }
        "oracle_compile_errors" => json!({ "owner": "HR", "name": "PKG" }),
        "oracle_search_source" => json!({ "owner": "HR", "needle": "commit" }),
        "oracle_plscope_inspect" => json!({ "owner": "HR", "name": "PKG" }),
        "oracle_explain_plan" => {
            json!({ "sql": "SELECT 1 FROM dual", "allow_plan_table_write": true })
        }
        "oracle_top_queries" => json!({ "metric": "elapsed", "top_n": 5 }),
        "oracle_plan_timeline" => json!({ "sql_id": "abc123def4567", "max_points": 5 }),
        "oracle_db_health" => json!({ "health_type": "all" }),
        "oracle_plsql_parse" => {
            json!({ "source": "CREATE OR REPLACE PACKAGE p AS PROCEDURE q; END;" })
        }
        "oracle_plsql_analyze" => json!({ "project_root": "" }),
        "oracle_plsql_what_breaks" => {
            json!({ "changeset": { "objects": [], "unclassified_files": [] } })
        }
        "oracle_plsql_lineage" => json!({ "project_root": "", "target": "APP.P" }),
        "oracle_lineage" => {
            json!({ "project_root": ".", "owner": "APP", "object": "P", "column": "C" })
        }
        "oracle_plsql_sast" => json!({ "project_root": "" }),
        "oracle_plsql_doc" => {
            json!({ "source": "/** doc */\nCREATE PROCEDURE p IS BEGIN NULL; END;" })
        }
        "oracle_plsql_live_snapshot" => {
            json!({ "schemas": ["APP"], "include_plscope": false })
        }
        "oracle_plsql_blast_radius" => {
            json!({ "schemas": ["APP"], "include_plscope": false, "changeset": { "objects": [], "unclassified_files": [] } })
        }
        "oracle_request_grant" => json!({"action":"status"}),
        "oracle_preview_sql" => json!({ "sql": "SELECT 1 FROM dual" }),
        "oracle_execute" => {
            json!({ "sql": "UPDATE employees SET name = name WHERE employee_id = 100" })
        }
        "oracle_compile_object" => json!({ "object_type": "PACKAGE", "name": "EMP_API" }),
        "oracle_change_request" => json!({"action":"status","change_request_id":"edition-fixture"}),
        "oracle_create_or_replace" => {
            json!({ "source_code": "CREATE OR REPLACE VIEW EMP_V AS SELECT 1 AS ID FROM dual" })
        }
        "oracle_patch_source" => {
            json!({ "object_type": "PACKAGE_BODY", "owner": "HR", "name": "EMP_API", "old_text": "NULL", "new_text": "NULL /* patched */" })
        }
        "current_database" => json!({}),
        "switch_database" => json!({ "db": "other" }),
        "enable_writes" => json!({ "ttl_seconds": 60 }),
        "disable_writes" => json!({}),
        "query" => {
            json!({ "sql": "SELECT o.id FROM app.orders o WHERE o.id = :1", "binds": [100] })
        }
        "execute_approved" => {
            let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
            json!({ "sql": sql, "token": "preview-issued-confirmation-placeholder" })
        }
        "compile_object" => json!({ "object_type": "PACKAGE", "object_name": "EMP_API" }),
        "compile_with_warnings" => {
            json!({ "object_type": "PACKAGE", "object_name": "EMP_API" })
        }
        "create_or_replace" => {
            json!({ "source_code": "CREATE OR REPLACE VIEW EMP_V AS SELECT 1 AS ID FROM dual" })
        }
        "patch_package" => {
            json!({ "owner": "HR", "object_name": "EMP_API", "search_text": "NULL", "replacement": "NULL /* patched */" })
        }
        "patch_view" => {
            json!({ "owner": "HR", "object_name": "EMP_V", "old_text": "CREATE TABLE ...", "new_text": "CREATE OR REPLACE VIEW EMP_V AS SELECT 1 AS ID FROM dual" })
        }
        "read_patch_preview" => json!({}),
        "deploy_ddl" => {
            json!({ "ddl": "CREATE OR REPLACE VIEW EMP_V AS SELECT 1 AS ID FROM dual" })
        }
        "list_objects" => json!({ "owner": "HR" }),
        "list_schemas" => json!({ "name_like": "APP%" }),
        "get_schema" => json!({ "owner": "HR" }),
        "describe_table" => json!({ "owner": "HR", "table_name": "EMPLOYEES" }),
        "describe_index" => json!({ "owner": "HR", "index_name": "EMP_NAME_IX" }),
        "describe_trigger" => json!({ "owner": "HR", "trigger_name": "EMP_BIU" }),
        "describe_view" => json!({ "owner": "HR", "view_name": "EMP_DETAILS_VIEW" }),
        "get_ddl" => {
            json!({ "object_type": "TABLE", "owner": "HR", "object_name": "EMPLOYEES" })
        }
        "get_object_source" => {
            json!({ "object_type": "PACKAGE", "owner": "HR", "object_name": "EMP_API" })
        }
        "get_errors" => json!({ "owner": "HR", "object_name": "PKG" }),
        "get_clob" => {
            json!({ "owner": "HR", "table": "DOCS", "clob_col": "BODY", "pk_col": "ID", "pk_val": "42" })
        }
        "preview_sql" => json!({ "sql": "SELECT 1 FROM dual" }),
        "oracle_checkpoint" => json!({ "name": "before_change" }),
        "oracle_undo_to" => json!({}),
        "oracle_preview_dml" => {
            json!({ "sql": "UPDATE employees SET salary = salary WHERE employee_id = 100" })
        }
        "oracle_semantic_search" => {
            // query_vector (not query_text) so the offline route does not require
            // the live 23.4 VECTOR_EMBEDDING capability; this proves routing and
            // deserialization against the mock, which is what this test asserts.
            json!({ "over": { "table": "DOCS", "column": "EMBEDDING" }, "query_vector": [0.1, 0.2, 0.3], "k": 5 })
        }
        other => panic!("no test args for {other}"),
    }
}

#[test]
fn every_registry_tool_routes_and_deserializes_offline() {
    for name in tool_names() {
        let dispatcher = OracleDispatcher::new_switchable(
            Box::new(OneRowMock),
            Some("dev".to_owned()),
            ddl_level(),
            Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        );
        let args = if name == "execute_approved" {
            let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
            let token = preview_confirm(&dispatcher, sql);
            json!({ "token": token })
        } else {
            args_for(name)
        };
        #[cfg(not(feature = "plsql-intelligence"))]
        if source_tool_needs_engine(name) {
            assert_engine_free_compile_counterpart(&[(name, args)]);
            continue;
        }
        let result = dispatcher.dispatch(name, args);
        if name == "oracle_change_request" {
            let error = result.expect_err("the offline profile has no change-request opt-in");
            assert_eq!(error.error_class, ErrorClass::PolicyDenied);
            assert_eq!(
                error.structured_reason.unwrap().category,
                ReasonCategory::EditionCrNotEnabled
            );
        } else if name == "oracle_plan_timeline" {
            let error = result.expect_err("offline mock cannot prove a Diagnostics Pack");
            assert_eq!(error.error_class, ErrorClass::PolicyDenied);
        } else if name == "oracle_semantic_search" {
            // The offline mock cannot prove a 23ai VECTOR capability, so the
            // tool must route and return the typed version refusal (never a
            // misleading success or OBJECT_NOT_FOUND) rather than succeed.
            let error = result.expect_err("offline mock cannot prove a 23ai VECTOR capability");
            assert_eq!(error.error_class, ErrorClass::RuntimeStateRequired);
        } else {
            let out =
                result.unwrap_or_else(|e| panic!("{name} should route + succeed offline: {e:?}"));
            assert!(out.is_object(), "{name} returns a JSON object");
        }
    }
}

#[test]
fn compatibility_aliases_route_to_prefixed_tools() {
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
    );
    for name in [
        "current_database",
        "switch_database",
        "query",
        "compile_object",
        "patch_package",
        "patch_view",
        "read_patch_preview",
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
        "preview_sql",
    ] {
        let out = dispatcher
            .dispatch(name, args_for(name))
            .unwrap_or_else(|e| panic!("{name} alias should route: {e:?}"));
        assert!(out.is_object(), "{name} returns a JSON object");
    }
}

#[test]
fn connection_info_reports_the_active_profile() {
    let dispatcher =
        OracleDispatcher::new_with_profile(Box::new(OneRowMock), Some("dev".to_owned()));
    let out = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("connection info");
    assert_eq!(out["active_profile"], json!("dev"));
    assert_eq!(out["connected"], json!(true));
    assert_eq!(out["metadata_cache_key"]["profile"], json!("dev"));
    assert!(
        out["metadata_cache_key"]["visible_schema"]
            .as_str()
            .is_some_and(|value| value.starts_with("schema-sha256:"))
    );
    assert_eq!(
        out["metadata_cache_key"]["serialization_contract_version"],
        json!(oraclemcp_db::ORACLE_CELL_STRUCTURED_CONTRACT_VERSION)
    );
    assert!(
        out["metadata_cache_key"]["db_fingerprint"]
            .as_str()
            .is_some_and(|value| value.starts_with("db-sha256:"))
    );
    assert!(
        out["metadata_cache_key"]["user"]
            .as_str()
            .is_some_and(|value| value.starts_with("user-sha256:"))
    );
    assert_eq!(out["connection"].get("module"), None);
    assert_eq!(out["connection"].get("client_identifier"), None);
    assert_eq!(out["connection"].get("program"), None);
    assert_eq!(out["connection"].get("client_driver"), None);
    let redacted_fields = out["connection"]["redacted_fields"]
        .as_array()
        .expect("redacted fields array");
    for field in ["module", "client_identifier", "program", "client_driver"] {
        assert!(
            redacted_fields.contains(&json!(field)),
            "{field} should be marked redacted in {out}"
        );
    }
    assert_eq!(out["connection"]["current_schema"], json!("APP"));
    assert_eq!(out["connection"]["service_name"], json!("freepdb1"));
    for field in ["current_schema", "service_name"] {
        assert!(
            !redacted_fields.contains(&json!(field)),
            "{field} should be visible to a local transport: {out}"
        );
    }
    assert_eq!(out["connection"]["read_only"], json!(false));
    let serialized = out.to_string();
    for forbidden in [
        "oraclemcp-test",
        "agent",
        "operator",
        "workstation",
        "oraclemcp-driver",
        "ORCL23A",
    ] {
        assert!(!serialized.contains(forbidden), "{forbidden} leaked: {out}");
    }
}

#[test]
fn connection_info_shows_effective_access_on_protected_profile_issue_44() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(OneRowMock),
        Some("prod_ro".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadOnly, true),
    );

    let out = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("protected connection info");

    assert_eq!(
        out["effective_access"]["operating_level"],
        json!("READ_ONLY")
    );
    assert_eq!(out["effective_access"]["max_level"], json!("READ_ONLY"));
    assert_eq!(out["effective_access"]["protected"], json!(true));
    assert_eq!(
        out["effective_access"]["writes_permitted_now"],
        json!(false)
    );
    assert_eq!(out["connection"]["open_mode"], json!("READ WRITE"));
    assert_eq!(out["connection"]["read_only"], json!(false));
    assert_eq!(
        out["connection"]["database_state"]["open_mode"],
        json!("READ WRITE")
    );
    assert_eq!(
        out["connection"]["database_state"]["read_only"],
        json!(false)
    );
}

#[test]
fn connection_info_shows_effective_access_after_confirmed_elevation() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
    );

    let preview = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
        )
        .expect("elevation preview");
    let token = preview["confirmation"]["confirm"]
        .as_str()
        .expect("preview confirmation token")
        .to_owned();
    dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({
                "level": "READ_WRITE",
                "ttl_seconds": 60,
                "execute": true,
                "token": token,
            }),
        )
        .expect("confirmed elevation");

    let out = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("connection info after elevation");
    assert_eq!(
        out["effective_access"]["operating_level"],
        json!("READ_WRITE")
    );
    assert_eq!(out["effective_access"]["max_level"], json!("READ_WRITE"));
    assert_eq!(out["effective_access"]["protected"], json!(false));
    assert_eq!(out["effective_access"]["writes_permitted_now"], json!(true));
    assert_eq!(
        out["connection"]["database_state"]["open_mode"],
        json!("READ WRITE")
    );
}

#[test]
fn connection_info_effective_access_reflects_narrower_oauth_scope() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let read_scope = scope_grant("oracle:read");

    let out = dispatcher
        .dispatch_with_context(
            "oracle_connection_info",
            json!({}),
            DispatchContext::with_scope_grant(&read_scope),
        )
        .expect("scoped connection info");

    assert_eq!(
        out["effective_access"]["operating_level"],
        json!("READ_ONLY")
    );
    assert_eq!(out["effective_access"]["max_level"], json!("READ_WRITE"));
    assert_eq!(out["effective_access"]["protected"], json!(false));
    assert_eq!(
        out["effective_access"]["writes_permitted_now"],
        json!(false)
    );
    assert_eq!(out["connection"]["read_only"], json!(false));
}

#[test]
fn connection_info_keeps_schema_and_service_redacted_for_remote_transport() {
    let dispatcher =
        OracleDispatcher::new_with_profile(Box::new(OneRowMock), Some("dev".to_owned()));
    let out = dispatcher
        .dispatch_with_context(
            "oracle_connection_info",
            json!({}),
            DispatchContext::default().with_local_transport(false),
        )
        .expect("remote connection info");

    assert!(out["connection"].get("current_schema").is_none());
    assert!(out["connection"].get("service_name").is_none());
    let redacted_fields = out["connection"]["redacted_fields"]
        .as_array()
        .expect("remote redacted fields array");
    for field in ["current_schema", "service_name"] {
        assert!(
            redacted_fields.contains(&json!(field)),
            "{field} must remain redacted for remote HTTP: {out}"
        );
    }
}

#[test]
fn connection_info_reports_stateless_read_strategy_when_configured() {
    let session_counts = Arc::new(TouchCounts::default());
    let stateless_counts = Arc::new(TouchCounts::default());
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools_and_stateless(
        Box::new(LabeledMock::new(
            "session",
            "single_session",
            session_counts.clone(),
        )),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| {
            Box::pin(async move { Err(DbError::Connect("unused".to_owned())) })
        }),
        StatelessReadStrategy::new(Some(Box::new(LabeledMock::new(
            "pool",
            "stateless_metadata_pool",
            stateless_counts.clone(),
        )))),
        CustomToolCatalog::default(),
        None,
    );

    let out = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("connection info");

    assert_eq!(
        out["connection"]["connection_strategy"],
        json!("pinned_plus_stateless")
    );
    assert_eq!(
        out["stateless_read_connection"]["strategy"],
        json!("stateless_metadata_pool")
    );
    assert_eq!(
        out["stateless_read_connection"]["pool_open_connections"],
        json!(1)
    );
    assert_eq!(session_counts.describe.load(Ordering::SeqCst), 1);
    assert_eq!(stateless_counts.describe.load(Ordering::SeqCst), 1);
    assert_eq!(
        session_counts.ping.load(Ordering::SeqCst),
        1,
        "the primary connection status must come from a current round trip"
    );
    assert_eq!(
        stateless_counts.ping.load(Ordering::SeqCst),
        1,
        "the stateless connection status must come from a current round trip"
    );
}

/// P2-8 HONESTY INVARIANT: the reported connection footprint must never
/// UNDERSTATE the number of physical Oracle sessions actually opened.
///
/// serve opens a pinned + stateless pair (two sessions) while an old build
/// reported `connection_strategy: single_session`. That is not a leak, but a
/// footprint report that names one session while two are live is a lie an
/// operator capacity-plans against. So this test counts the DISTINCT physical
/// connections that were actually touched (each observed via its own current
/// round trip) and refuses any reported strategy whose implied session count is
/// smaller. If a future change ever reports `single_session` while a second
/// connection is provably live, this fails — which is exactly the regression
/// the bead exists to catch.
#[test]
fn reported_footprint_never_understates_the_observable_session_count() {
    let session_counts = Arc::new(TouchCounts::default());
    let stateless_counts = Arc::new(TouchCounts::default());
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools_and_stateless(
        Box::new(LabeledMock::new(
            "session",
            "single_session",
            session_counts.clone(),
        )),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| {
            Box::pin(async move { Err(DbError::Connect("unused".to_owned())) })
        }),
        StatelessReadStrategy::new(Some(Box::new(LabeledMock::new(
            "pool",
            "stateless_metadata_pool",
            stateless_counts.clone(),
        )))),
        CustomToolCatalog::default(),
        None,
    );

    let out = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("connection info");

    // Count the DISTINCT physical sessions that were actually observed, each by
    // its own current round trip (a describe is the observation that proves a
    // live session, not a cached claim about one).
    let mut observed_sessions = 0usize;
    if session_counts.describe.load(Ordering::SeqCst) > 0 {
        observed_sessions += 1;
    }
    if stateless_counts.describe.load(Ordering::SeqCst) > 0 {
        observed_sessions += 1;
    }
    assert_eq!(
        observed_sessions, 2,
        "the pinned + stateless pair must be two observable physical sessions: {out}"
    );

    // The reported strategy's implied session count must be >= what is observably
    // live. `single_session` implies 1; the pinned_plus_stateless family implies
    // 2. Reporting single_session here would understate the footprint.
    let reported = out["connection"]["connection_strategy"]
        .as_str()
        .expect("connection_strategy is reported");
    let implied = match reported {
        "single_session" => 1,
        "pinned_plus_stateless" | "pinned_plus_stateless_degraded" => 2,
        other => panic!("unrecognized connection_strategy {other:?}: {out}"),
    };
    assert!(
        implied >= observed_sessions,
        "the reported footprint {reported:?} implies {implied} session(s) but \
         {observed_sessions} physical sessions are observably live — the report \
         understates the real footprint: {out}"
    );
    assert_ne!(
        reported, "single_session",
        "a second physical session is live, so single_session is a false footprint: {out}"
    );

    // And the second session must be surfaced in its own block, not folded away.
    assert_eq!(
        out["stateless_read_connection"]["connected"],
        json!(true),
        "the stateless session must be reported as its own connected block: {out}"
    );
}

#[test]
fn profile_switch_opens_one_connection_bundle() {
    let config = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "dev"
        connect_string = "dev:1521/svc"

        [[profiles]]
        name = "other"
        connect_string = "other:1521/svc"
        credential_ref = "env:ROTATING_PASSWORD"
        "#,
    )
    .expect("config");
    let state = ProfileDrainState::from_config(config);
    let bundle_calls = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&bundle_calls);
    let retired_session_counts = Arc::new(TouchCounts::default());
    let retired_pool_counts = Arc::new(TouchCounts::default());
    let next_session_counts = Arc::new(TouchCounts::default());
    let next_pool_counts = Arc::new(TouchCounts::default());
    let connector_session_counts = Arc::clone(&next_session_counts);
    let connector_pool_counts = Arc::clone(&next_pool_counts);
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools_and_stateless(
        Box::new(LabeledMock::new(
            "dev-session",
            "single_session",
            Arc::clone(&retired_session_counts),
        )),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(move |_cx, generation| {
            assert_eq!(generation.profile(), "other");
            assert_eq!(
                generation
                    .config()
                    .and_then(|config| config.profile("other"))
                    .and_then(|profile| profile.credential_ref.as_deref()),
                Some("env:ROTATING_PASSWORD")
            );
            calls.fetch_add(1, Ordering::SeqCst);
            let session_counts = Arc::clone(&connector_session_counts);
            let pool_counts = Arc::clone(&connector_pool_counts);
            Box::pin(async move {
                Ok(ProfileConnectionBundle::new(
                    Box::new(LabeledMock::new(
                        "bundle-session",
                        "single_session",
                        session_counts,
                    )),
                    Some(Box::new(LabeledMock::new(
                        "bundle-pool",
                        "stateless_metadata_pool",
                        pool_counts,
                    ))),
                ))
            })
        }),
        StatelessReadStrategy::new(Some(Box::new(LabeledMock::new(
            "dev-pool",
            "stateless_metadata_pool",
            Arc::clone(&retired_pool_counts),
        )))),
        CustomToolCatalog::default(),
        None,
    )
    .with_profile_drain_state(state);

    let before_generation = catalog_generation(&dispatcher);
    dispatcher
        .dispatch("oracle_switch_profile", json!({ "profile": "other" }))
        .expect("bundle switch succeeds");
    assert_eq!(catalog_generation(&dispatcher), before_generation + 1);
    assert_eq!(bundle_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        retired_session_counts.close.load(Ordering::SeqCst),
        1,
        "profile replacement logically closes the retired pinned session"
    );
    assert_eq!(
        retired_pool_counts.close.load(Ordering::SeqCst),
        1,
        "profile replacement logically closes the retired stateless pool"
    );
    let query = dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect("primary bundle connection is active");
    assert_eq!(query["rows"][0]["LABEL"], json!("bundle-session"));
    let schemas = dispatcher
        .dispatch("oracle_list_schemas", json!({ "max_rows": 1 }))
        .expect("stateless bundle connection is active");
    assert_eq!(schemas["schemas"][0]["SCHEMA_NAME"], json!("bundle-pool"));
}

struct RecoverablePinnedReadMock {
    calls: Arc<AtomicUsize>,
    closes: Arc<AtomicUsize>,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for RecoverablePinnedReadMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        self.closes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        // Admission reads (session context, catalog closure and SCN evidence)
        // must complete. Only the already-admitted caller SQL represents the
        // proven-idempotent read whose lost wire may be retried.
        if sql.to_ascii_lowercase().contains("select 1 as c") {
            self.calls.fetch_add(1, Ordering::SeqCst);
            return Err(DbError::ConnectionLost(
                "injected guarded-read connection loss".to_owned(),
            ));
        }
        OneRowMock.query_rows(_cx, sql, binds).await
    }

    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

#[test]
fn issue47_desync_read_recycles_and_retries_once() {
    use oraclemcp_audit::{AuditError, AuditRecord, AuditSink, MemoryAuditSink, SigningKey};

    struct SharedSink(Arc<MemoryAuditSink>);
    impl AuditSink for SharedSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
        }

        fn append_with_verdict_certificate(
            &self,
            record: &AuditRecord,
            certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
        ) -> Result<(), AuditError> {
            self.0.append_with_verdict_certificate(record, certificate)
        }

        fn flush(&self) -> Result<(), AuditError> {
            self.0.flush()
        }
    }

    let config = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "dev"
        connect_string = "dev:1521/svc"
        "#,
    )
    .expect("config");
    let state = ProfileDrainState::from_config(config);
    let first_calls = Arc::new(AtomicUsize::new(0));
    let first_closes = Arc::new(AtomicUsize::new(0));
    let connector_calls = Arc::new(AtomicUsize::new(0));
    let replacement_counts = Arc::new(TouchCounts::default());
    let calls_for_connector = Arc::clone(&connector_calls);
    let counts_for_connector = Arc::clone(&replacement_counts);
    let sink = Arc::new(MemoryAuditSink::new());
    let auditor = Arc::new(oraclemcp_audit::Auditor::new(
        Box::new(SharedSink(Arc::clone(&sink))),
        SigningKey::new("a4e-test-key", b"a4e-session-recycle-test-key-123".to_vec())
            .expect("valid test key"),
    ));
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools_and_stateless(
        Box::new(RecoverablePinnedReadMock {
            calls: Arc::clone(&first_calls),
            closes: Arc::clone(&first_closes),
        }),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(move |_cx, generation| {
            assert_eq!(generation.profile(), "dev");
            calls_for_connector.fetch_add(1, Ordering::SeqCst);
            let counts = Arc::clone(&counts_for_connector);
            Box::pin(async move {
                Ok(session_bundle(LabeledMock::new(
                    "recycled-session",
                    "single_session",
                    counts,
                )))
            })
        }),
        StatelessReadStrategy::none(),
        CustomToolCatalog::default(),
        None,
    )
    .with_profile_drain_state(state)
    .with_auditor(auditor);

    let before_generation = catalog_generation(&dispatcher);
    let response = dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 AS C FROM dual" }))
        .expect("the one permitted retry re-leases and completes the proven read");
    assert_eq!(response["rows"][0]["LABEL"], json!("recycled-session"));
    assert_eq!(first_calls.load(Ordering::SeqCst), 1);
    assert_eq!(connector_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        first_closes.load(Ordering::SeqCst),
        1,
        "the retired pinned session is logically closed after recycle"
    );
    assert_eq!(
        replacement_counts.query.load(Ordering::SeqCst),
        2,
        "the replacement performs both its SCN proof and the retried caller read"
    );
    assert_eq!(
        catalog_generation(&dispatcher),
        before_generation + 3,
        "the failed admitted read, reconnect, and retried semantic proof each refresh catalog evidence"
    );
    assert!(
        dispatcher
            .connection_quarantine()
            .expect("quarantine lock")
            .is_none(),
        "successful recycle clears the recoverable quarantine"
    );
    let records = sink.records();
    let recycle_records = records
        .iter()
        .filter(|record| {
            record.tool == "lane_lifecycle"
                && record
                    .cancel
                    .as_ref()
                    .is_some_and(|cancel| cancel.reason == "session_recycle")
        })
        .collect::<Vec<_>>();
    assert_eq!(recycle_records.len(), 1);
    assert_eq!(recycle_records[0].outcome, AuditOutcome::UnknownDiscarded);
    assert_eq!(
        recycle_records[0]
            .cancel
            .as_ref()
            .map(|cancel| cancel.reason.as_str()),
        Some("session_recycle")
    );
    assert!(recycle_records[0].hash_is_valid());
}

#[test]
fn nonrecoverable_pinned_quarantine_still_refuses_without_reconnect() {
    let connector_calls = Arc::new(AtomicUsize::new(0));
    let calls_for_connector = Arc::clone(&connector_calls);
    let counts = Arc::new(TouchCounts::default());
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(LabeledMock::new("old-session", "single_session", counts)),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(move |_cx, _generation| {
            calls_for_connector.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(session_bundle(OneRowMock)) })
        }),
    );
    mark_connection_quarantined(
        &dispatcher.quarantine,
        AuditOutcome::UnknownDiscarded,
        "teardown failed after database outcome became uncertain",
    )
    .expect("test quarantine");

    let err = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({ "owner": "APP", "table": "ORDERS", "max_rows": 1 }),
        )
        .expect_err("hard quarantine must not reconnect implicitly");
    assert_eq!(err.error_class, ErrorClass::RuntimeStateRequired);
    assert_eq!(
        connector_calls.load(Ordering::SeqCst),
        0,
        "nonrecoverable quarantine refuses before the connector can open a replacement"
    );
}

#[test]
fn issue47_open_checkpoint_is_not_silently_relet() {
    let connector_calls = Arc::new(AtomicUsize::new(0));
    let calls_for_connector = Arc::clone(&connector_calls);
    let counts = Arc::new(TouchCounts::default());
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(LabeledMock::new("old-session", "single_session", counts)),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(move |_cx, _generation| {
            calls_for_connector.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move { Ok(session_bundle(OneRowMock)) })
        }),
    );
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    runtime.block_on(async {
        let cx = Cx::current().expect("block_on installs a current Cx");
        let state = dispatcher.state.lock(&cx).await.expect("state lock");
        state.checkpoints.commit_open("CP_ISSUE47");
        drop(state);
        mark_connection_quarantined_recoverable(
            &dispatcher.quarantine,
            AuditOutcome::UnknownDiscarded,
            "synthetic lost session while checkpoint was open",
        )
        .expect("test quarantine");

        let budget = RequestBudget::from_profile(cx.now(), None);
        let error = dispatcher
            .recycle_pinned_session_if_needed(&cx, &budget)
            .await
            .expect_err("open checkpoint must prevent automatic re-lease");
        assert_eq!(error.error_class, ErrorClass::RuntimeStateRequired);
        assert_eq!(error.statement_outcome, Some(StatementOutcome::RolledBack));
        assert!(error.message.contains("rolled back"), "{}", error.message);
        assert_eq!(
            connector_calls.load(Ordering::SeqCst),
            0,
            "a dead checkpoint workspace must not acquire a replacement session"
        );
        assert!(
            !dispatcher
                .state
                .lock(&cx)
                .await
                .expect("state lock")
                .checkpoints
                .is_open(),
            "local checkpoint metadata must not survive a lost Oracle session"
        );
        let quarantine = dispatcher
            .connection_quarantine()
            .expect("quarantine lock")
            .expect("checkpoint loss remains quarantined");
        assert_eq!(quarantine.outcome, AuditOutcome::RolledBack);
        assert!(!quarantine.recycle_allowed);
    });
}

#[test]
fn reload_rejects_a_connection_prepared_from_the_stale_generation() {
    let before = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "dev"
        connect_string = "dev:1521/svc"

        [[profiles]]
        name = "prod"
        connect_string = "old-prod:1521/svc"
        "#,
    )
    .expect("before config");
    let after = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "dev"
        connect_string = "dev:1521/svc"

        [[profiles]]
        name = "prod"
        connect_string = "new-prod:1521/svc"
        "#,
    )
    .expect("after config");
    let drain = ProfileDrainState::from_config(before.clone());
    let (started_tx, started_rx) = std_mpsc::channel();
    let (release_tx, release_rx) = std_mpsc::channel();
    let first_release = Arc::new(Mutex::new(Some(release_rx)));
    let release_for_connector = Arc::clone(&first_release);
    let connector_calls = Arc::new(AtomicUsize::new(0));
    let calls_for_connector = Arc::clone(&connector_calls);
    let dispatcher = Arc::new(
        OracleDispatcher::new_switchable(
            Box::new(LabeledMock::new(
                "old-lane",
                "single_session",
                Arc::new(TouchCounts::default()),
            )),
            Some("dev".to_owned()),
            default_read_only_level(),
            Arc::new(move |_cx, generation| {
                let generation_number = generation.generation();
                let call = calls_for_connector.fetch_add(1, Ordering::SeqCst);
                let release = if call == 0 {
                    release_for_connector.lock().expect("release mutex").take()
                } else {
                    None
                };
                let started_tx = started_tx.clone();
                Box::pin(async move {
                    if let Some(release) = release {
                        started_tx.send(()).expect("announce blocked connector");
                        release.recv().expect("release blocked connector");
                    }
                    let label = match generation_number {
                        1 => "generation-1",
                        2 => "generation-2",
                        _ => "unexpected-generation",
                    };
                    Ok(session_bundle(LabeledMock::new(
                        label,
                        "single_session",
                        Arc::new(TouchCounts::default()),
                    )))
                })
            }),
        )
        .with_profile_drain_state(drain.clone()),
    );

    let switching = Arc::clone(&dispatcher);
    let stale_switch = std::thread::spawn(move || {
        switching.dispatch("oracle_switch_profile", json!({ "profile": "prod" }))
    });
    started_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("generation-1 connector blocks after admission");
    drain
        .apply_config_reload_plan(&ConfigReloadPlan::between(&before, &after), &before, &after)
        .expect("generation-2 reload applies while connector is blocked");
    release_tx.send(()).expect("release generation-1 connector");

    let error = stale_switch
        .join()
        .expect("stale switch thread")
        .expect_err("generation-1 connection cannot bind after generation-2 reload");
    assert_eq!(error.error_class, ErrorClass::RuntimeStateRequired);
    assert!(error.message.contains("draining"));

    let current = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("old lane remains active after stale switch rejection");
    assert_eq!(current["active_profile"], json!("dev"));
    let query = dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect("old connection remains usable");
    assert_eq!(query["rows"][0]["LABEL"], json!("old-lane"));

    let switched = dispatcher
        .dispatch("oracle_switch_profile", json!({ "profile": "prod" }))
        .expect("the current generation can be opened after stale rejection");
    assert_eq!(switched["profile_generation"], json!(2));
    let query = dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect("generation-2 connection is active");
    assert_eq!(query["rows"][0]["LABEL"], json!("generation-2"));
    assert_eq!(connector_calls.load(Ordering::SeqCst), 2);
}

#[test]
fn stateless_pool_is_used_only_for_metadata_tools() {
    let session_counts = Arc::new(TouchCounts::default());
    let stateless_counts = Arc::new(TouchCounts::default());
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools_and_stateless(
        Box::new(LabeledMock::new(
            "session",
            "single_session",
            session_counts.clone(),
        )),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| {
            Box::pin(async move { Err(DbError::Connect("unused".to_owned())) })
        }),
        StatelessReadStrategy::new(Some(Box::new(LabeledMock::new(
            "pool",
            "stateless_metadata_pool",
            stateless_counts.clone(),
        )))),
        CustomToolCatalog::default(),
        None,
    );

    let schemas = dispatcher
        .dispatch("oracle_list_schemas", json!({ "max_rows": 1 }))
        .expect("metadata uses stateless connection");
    assert_eq!(schemas["schemas"][0]["SCHEMA_NAME"], json!("pool"));
    assert_eq!(session_counts.query.load(Ordering::SeqCst), 0);
    assert_eq!(stateless_counts.query.load(Ordering::SeqCst), 1);

    let query = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT 1 AS label FROM dual" }),
        )
        .expect("read query stays on pinned session");
    assert_eq!(query["rows"][0]["LABEL"], json!("session"));
    assert_eq!(session_counts.query.load(Ordering::SeqCst), 1);
    assert_eq!(stateless_counts.query.load(Ordering::SeqCst), 1);

    let _sample = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({ "owner": "APP", "table": "T", "max_rows": 1 }),
        )
        .expect("sample rows stays on pinned session");
    assert_eq!(session_counts.query.load(Ordering::SeqCst), 2);
    assert_eq!(stateless_counts.query.load(Ordering::SeqCst), 1);
}

#[test]
fn connection_info_degrades_when_describe_fails() {
    let dispatcher =
        OracleDispatcher::new_with_profile(Box::new(DescribeFailingMock), Some("dev".to_owned()));

    for tool in ["oracle_connection_info", "current_database"] {
        let out = dispatcher
            .dispatch(tool, json!({}))
            .unwrap_or_else(|e| panic!("{tool} should degrade without tool error: {e:?}"));
        assert_eq!(out["active_profile"], json!("dev"));
        assert_eq!(out["connected"], json!(false));
        assert_eq!(out["connection"], Value::Null);
        assert_eq!(
            out["connection_error"]["error_class"],
            json!("RUNTIME_STATE_REQUIRED")
        );
        assert_eq!(
            out["connection_error"]["suggested_tool"],
            json!("oracle_list_profiles")
        );
        assert!(
            out["connection_error"]["next_steps"]
                .as_array()
                .is_some_and(|steps| steps.iter().any(|step| {
                    step.as_str()
                        .is_some_and(|step| step.contains("oracle_list_profiles"))
                })),
            "connection metadata failures retain an envelope with direct next steps: {out}"
        );
        assert_eq!(
            out["next_actions"][0]["tool"],
            json!("oracle_list_profiles")
        );
        assert_eq!(out["next_actions"][1]["command"], json!("oraclemcp"));
        assert_eq!(
            out["next_actions"][1]["args"],
            json!(["--json", "doctor", "--online", "--profile", "dev"])
        );
    }
}

#[test]
fn connection_info_reports_disconnected_when_the_liveness_round_trip_fails() {
    let pings = Arc::new(AtomicUsize::new(0));
    let describes = Arc::new(AtomicUsize::new(0));
    let dispatcher = OracleDispatcher::new_with_profile(
        Box::new(PingFailingMock {
            pings: Arc::clone(&pings),
            describes: Arc::clone(&describes),
        }),
        Some("dev".to_owned()),
    );

    let out = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("connection diagnostics report an in-band liveness failure");

    assert_eq!(out["active_profile"], json!("dev"));
    assert_eq!(out["connected"], json!(false));
    assert_eq!(out["connection"], Value::Null);
    assert_eq!(out["connection_error"]["error_class"], json!("TRANSIENT"));
    assert!(
        out["connection_error"]["next_steps"]
            .as_array()
            .is_some_and(|steps| !steps.is_empty()),
        "a failed connection probe must retain actionable envelope guidance: {out}"
    );
    assert_eq!(pings.load(Ordering::SeqCst), 1);
    assert_eq!(describes.load(Ordering::SeqCst), 0);
}

#[test]
fn capability_surface_liveness_ping_quarantines_an_uncertain_retained_session() {
    let pings = Arc::new(AtomicUsize::new(0));
    let describes = Arc::new(AtomicUsize::new(0));
    let dispatcher = OracleDispatcher::new_with_profile(
        Box::new(PingFailingMock {
            pings: Arc::clone(&pings),
            describes: Arc::clone(&describes),
        }),
        Some("dev".to_owned()),
    );
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    let outcome = runtime.block_on(async {
        let cx = Cx::current().expect("block_on installs a current Cx");
        dispatcher
            .mcp_surface_state(
                &cx,
                DispatchContext::default(),
                McpSurfaceDetail::Connection,
            )
            .await
    });

    match outcome {
        Outcome::Err(error) => assert_eq!(error.error_class, ErrorClass::Transient),
        other => panic!("uncertain liveness failure must not produce a healthy surface: {other:?}"),
    }
    assert_eq!(pings.load(Ordering::SeqCst), 1);
    assert_eq!(describes.load(Ordering::SeqCst), 0);
    assert_eq!(
        dispatcher
            .connection_quarantine()
            .expect("quarantine lock")
            .expect("uncertain liveness ping quarantines retained session")
            .outcome,
        AuditOutcome::UnknownDiscarded
    );
}

#[test]
fn profile_response_omits_connection_and_secret_material() {
    let cfg = OracleMcpConfig::from_toml_str(
        r#"
            default_profile = "prod"

            [[profiles]]
            name = "prod"
            description = "Production profile"
            connect_string = "prod:1521/svc"
            username = "svc_acct"
            credential_ref = "env:ORACLE_PASSWORD"
            max_level = "READ_ONLY"
            default_level = "READ_ONLY"

            [profiles.proxy_auth]
            proxy_user = "svc_acct"
            target_schema = "APP_OWNER"
            "#,
    )
    .expect("valid config");

    let drain = ProfileDrainState::from_config(cfg);
    let out =
        profiles_response(&McpExposurePolicy::AllowAll, &drain).expect("accepted profile snapshot");
    assert_eq!(out["profiles"][0]["name"], json!("prod"));
    assert_eq!(out["profiles"][0]["is_default"], json!(true));

    let serialized = serde_json::to_string(&out).expect("json");
    for hidden in [
        "prod:1521/svc",
        "svc_acct",
        "APP_OWNER",
        "ORACLE_PASSWORD",
        "connect_string",
        "credential_ref",
        "proxy_auth",
        "target_schema",
        "username",
    ] {
        assert!(
            !serialized.contains(hidden),
            "{hidden} leaked into profile response"
        );
    }
}

#[test]
fn failed_profile_switch_does_not_replace_the_current_connection() {
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| {
            Box::pin(async move { Err(DbError::Connect("connect failed".to_owned())) })
        }),
    );

    let err = dispatcher
        .dispatch("oracle_switch_profile", json!({ "db": "broken" }))
        .expect_err("canonical switch profile accepts db alias before switch errors");
    assert_eq!(err.error_class, ErrorClass::ConnectionFailed);

    let out = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("current connection still usable");
    assert_eq!(out["active_profile"], json!("dev"));
}

#[test]
fn switch_profile_at_capacity_keeps_old_conn() {
    let old_counts = Arc::new(TouchCounts::default());
    let new_counts = Arc::new(TouchCounts::default());
    let connector_calls = Arc::new(AtomicUsize::new(0));
    let new_counts_for_connector = new_counts.clone();
    let connector_calls_for_connector = connector_calls.clone();
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools(
        Box::new(LabeledMock::new(
            "old",
            "single_session",
            old_counts.clone(),
        )),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(move |_cx, profile| {
            assert_eq!(profile.profile(), "other");
            connector_calls_for_connector.fetch_add(1, Ordering::SeqCst);
            let counts = new_counts_for_connector.clone();
            Box::pin(async move {
                Ok(session_bundle(LabeledMock::new(
                    "new",
                    "single_session",
                    counts,
                )))
            })
        }),
        CustomToolCatalog::default(),
        Some(Arc::new(|profile, _level| {
            assert_eq!(profile.profile(), "other");
            Err(
                ErrorEnvelope::new(ErrorClass::AtCapacity, "profile capacity exhausted")
                    .with_retry_after_ms(250),
            )
        })),
    );

    let err = dispatcher
        .dispatch("oracle_switch_profile", json!({ "profile": "other" }))
        .expect_err("capacity refusal aborts the switch before commit");
    assert_eq!(err.error_class, ErrorClass::AtCapacity);
    assert_eq!(
        connector_calls.load(Ordering::SeqCst),
        1,
        "the replacement connection was acquired before the capacity refusal"
    );
    assert_eq!(
        new_counts.describe.load(Ordering::SeqCst),
        1,
        "the prepared replacement was described before the refusal"
    );

    let query = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT 1 AS label FROM dual" }),
        )
        .expect("old pinned connection remains usable");
    assert_eq!(query["rows"][0]["LABEL"], json!("old"));
    assert_eq!(old_counts.query.load(Ordering::SeqCst), 1);

    let out = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("active profile remains the old profile");
    assert_eq!(out["active_profile"], json!("dev"));
}

#[test]
fn poisoned_quarantine_during_switch_returns_without_generation_deadlock() {
    let config = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "dev"
        connect_string = "dev:1521/svc"

        [[profiles]]
        name = "other"
        connect_string = "other:1521/svc"
        "#,
    )
    .expect("config");
    let drain = ProfileDrainState::from_config(config);
    let dispatcher = Arc::new(
        OracleDispatcher::new_switchable(
            Box::new(OneRowMock),
            Some("dev".to_owned()),
            default_read_only_level(),
            Arc::new(|_cx, _generation| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        )
        .with_profile_drain_state(drain.clone()),
    );

    let poison_target = Arc::clone(&dispatcher);
    let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _guard = poison_target.quarantine.lock().expect("quarantine lock");
        panic!("poison quarantine for regression");
    }));
    assert!(poisoned.is_err());

    let worker = Arc::clone(&dispatcher);
    let (result_tx, result_rx) = std_mpsc::channel();
    let thread = std::thread::spawn(move || {
        result_tx
            .send(worker.dispatch("oracle_switch_profile", json!({ "profile": "other" })))
            .expect("send switch result");
    });
    let error = result_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("switch must not deadlock while dropping the pending lease")
        .expect_err("poisoned quarantine aborts switch");
    thread.join().expect("switch thread");
    assert_eq!(error.error_class, ErrorClass::Internal);
    assert!(error.message.contains("connection-quarantine mutex"));
    assert_eq!(
        dispatcher.request_timeout().expect("request timeout lock"),
        Some(DEFAULT_REQUEST_TIMEOUT),
        "fallible commit setup restores the old lane timeout"
    );

    let generations = drain.inner.lock().expect("generation lock");
    assert_eq!(
        generations.profiles["dev"].live_generations.get(&1),
        Some(&1),
        "the old lane keeps its generation lease"
    );
    assert!(
        generations.profiles["other"].live_generations.is_empty(),
        "the failed prepared lane releases its lease after the generation lock"
    );
}

#[test]
fn missing_profile_switch_target_is_actionable_invalid_arguments() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let err = dispatcher
        .dispatch("oracle_switch_profile", json!({}))
        .expect_err("missing profile target is rejected before reconnect");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert!(err.message.contains("profile"));
    assert!(err.message.contains("db"));
    assert_eq!(err.suggested_tool.as_deref(), Some("oracle_list_profiles"));
    assert!(
        err.next_steps
            .iter()
            .any(|step| step.contains("oracle_list_profiles"))
    );

    let err = dispatcher
        .dispatch("switch_database", json!({ "db": " " }))
        .expect_err("blank db alias is rejected before reconnect");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert!(err.message.contains("profile"));
    assert!(err.message.contains("db"));
    assert_eq!(err.suggested_tool.as_deref(), Some("oracle_list_profiles"));
}

#[test]
fn profile_switch_reports_metadata_errors_after_switching() {
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(DescribeFailingMock)) })),
    );

    let out = dispatcher
        .dispatch("oracle_switch_profile", json!({ "profile": "offline" }))
        .expect("switch succeeds even if metadata is unavailable");
    assert_eq!(out["active_profile"], json!("offline"));
    assert_eq!(out["connected"], json!(false));
    assert_eq!(out["connection"], Value::Null);
    assert_eq!(out["custom_tool_count"], json!(0));
    assert_eq!(
        out["connection_error"]["error_class"],
        json!("RUNTIME_STATE_REQUIRED")
    );
    assert_eq!(
        out["connection_error"]["suggested_tool"],
        json!("oracle_list_profiles")
    );

    let current = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("current profile uses the switched connection");
    assert_eq!(current["active_profile"], json!("offline"));
    assert_eq!(current["connected"], json!(false));
}

/// The switch response must carry the switched-to profile's session-level view
/// so callers can verify a protected profile's immutable READ_ONLY ceiling
/// without a second round-trip. Regression guard for the e2e ladder assertion
/// "protected profile reports its immutable READ_ONLY ceiling".
#[test]
fn profile_switch_response_includes_session_level_view() {
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
    );

    let out = dispatcher
        .dispatch("oracle_switch_profile", json!({ "profile": "other" }))
        .expect("switch succeeds");
    assert_eq!(out["active_profile"], json!("other"));
    assert_eq!(out["connected"], json!(true));

    let session = out
        .get("session")
        .expect("switch response must include a session field");
    assert!(
        session.get("max_level").is_some(),
        "session view must report max_level"
    );
    assert!(
        session.get("protected").is_some(),
        "session view must report protected"
    );
    assert!(
        session.get("current_level").is_some(),
        "session view must report current_level"
    );
}

/// E5 connection-scope isolation: a switchable dispatcher with an explicit
/// allow-list containing only `agent_ro` (NOT `prod_admin`). Used by the
/// adversarial isolation tests below.
fn exposed_only_dispatcher() -> OracleDispatcher {
    OracleDispatcher::new_switchable(
        Box::new(OneRowMock),
        Some("agent_ro".to_owned()),
        default_read_only_level(),
        // The connector would happily connect to anything; the E5 gate must
        // refuse the non-exposed name BEFORE the connector is ever reached.
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
    )
    .with_mcp_exposure(McpExposurePolicy::AllowList(
        ["agent_ro".to_owned()].into_iter().collect(),
    ))
}

#[test]
fn e5_switch_to_an_exposed_profile_is_allowed() {
    let dispatcher = exposed_only_dispatcher();
    let out = dispatcher
        .dispatch("oracle_switch_profile", json!({ "profile": "agent_ro" }))
        .expect("switching to an mcp_exposed profile is permitted");
    assert_eq!(out["active_profile"], json!("agent_ro"));
}

#[test]
fn switch_profile_shows_effective_access() {
    let dispatcher = exposed_only_dispatcher();

    let out = dispatcher
        .dispatch("oracle_switch_profile", json!({ "profile": "agent_ro" }))
        .expect("switch to exposed profile");

    assert_eq!(
        out["effective_access"]["operating_level"],
        json!("READ_ONLY")
    );
    assert_eq!(out["effective_access"]["max_level"], json!("READ_ONLY"));
    assert_eq!(out["effective_access"]["protected"], json!(false));
    assert_eq!(
        out["effective_access"]["writes_permitted_now"],
        json!(false)
    );
    assert_eq!(out["connection"]["open_mode"], json!("READ WRITE"));
    assert_eq!(out["connection"]["read_only"], json!(false));
    assert_eq!(
        out["connection"]["database_state"]["open_mode"],
        json!("READ WRITE")
    );
}

#[test]
fn e5_adversarial_guessed_non_exposed_profile_is_rejected_by_switch() {
    // The load-bearing E5 adversarial test: an agent that GUESSES the name of a
    // profile the operator did not expose (`prod_admin`) must be refused by
    // oracle_switch_profile, and the refusal must not reveal that the name
    // happened to match a real-but-hidden profile (same envelope as a wholly
    // unknown name).
    let dispatcher = exposed_only_dispatcher();

    let hidden = dispatcher
        .dispatch("oracle_switch_profile", json!({ "profile": "prod_admin" }))
        .expect_err("a guessed non-exposed profile is refused by switch");
    let unknown = dispatcher
        .dispatch(
            "oracle_switch_profile",
            json!({ "profile": "totally_made_up" }),
        )
        .expect_err("a wholly unknown profile is refused by switch");

    assert_eq!(hidden.error_class, ErrorClass::InvalidArguments);
    assert_eq!(unknown.error_class, ErrorClass::InvalidArguments);
    // Indistinguishable: a hidden profile and an unknown one yield the identical
    // class and (modulo the echoed name) message, so the agent learns nothing.
    assert_eq!(
        hidden.message.replace("prod_admin", "X"),
        unknown.message.replace("totally_made_up", "X"),
        "a hidden profile must be indistinguishable from an unknown one"
    );
    assert_eq!(
        hidden.suggested_tool.as_deref(),
        Some("oracle_list_profiles")
    );

    // And the active connection is untouched — the failed switch never reached
    // the connector.
    let current = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("current connection still usable");
    assert_eq!(current["active_profile"], json!("agent_ro"));

    // The `switch_database`/`db` compatibility alias is gated identically.
    let alias = dispatcher
        .dispatch("switch_database", json!({ "db": "prod_admin" }))
        .expect_err("the db alias is gated by E5 too");
    assert_eq!(alias.error_class, ErrorClass::InvalidArguments);
}

#[test]
fn e5_list_profiles_omits_non_exposed_profiles() {
    // The served oracle_list_profiles must filter to the exposure allow-list, so
    // a hidden profile never appears (and so can never be guessed FROM the list).
    let cfg = OracleMcpConfig::from_toml_str(
        r#"
            [[profiles]]
            name = "agent_ro"
            connect_string = "ro:1521/svc"
            mcp_exposed = true

            [[profiles]]
            name = "prod_admin"
            connect_string = "prod:1521/svc"
            "#,
    )
    .expect("valid config");

    let exposed = McpExposurePolicy::AllowList(["agent_ro".to_owned()].into_iter().collect());
    let drain = ProfileDrainState::from_config(cfg);
    let out = profiles_response(&exposed, &drain).expect("accepted profile snapshot");
    let names: Vec<&str> = out["profiles"]
        .as_array()
        .expect("profiles array")
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["agent_ro"],
        "only the exposed profile is listed"
    );
    let serialized = serde_json::to_string(&out).expect("json");
    assert!(
        !serialized.contains("prod_admin"),
        "a non-exposed profile name must never be surfaced"
    );
}

#[test]
fn s5_draining_profiles_are_not_listed_or_switchable() {
    let cfg = OracleMcpConfig::from_toml_str(
        r#"
            [[profiles]]
            name = "agent_ro"
            connect_string = "ro:1521/svc"

            [[profiles]]
            name = "rotated"
            connect_string = "rotated:1521/svc"
            "#,
    )
    .expect("valid config");
    let after = OracleMcpConfig::from_toml_str(
        r#"
            [[profiles]]
            name = "agent_ro"
            connect_string = "ro:1521/svc"
            "#,
    )
    .expect("valid reloaded config");
    let plan = ConfigReloadPlan::between(&cfg, &after);
    let drain = ProfileDrainState::from_config(cfg.clone());
    drain
        .apply_config_reload_plan(&plan, &cfg, &after)
        .expect("reload plan applies");

    let out =
        profiles_response(&McpExposurePolicy::AllowAll, &drain).expect("accepted profile snapshot");
    let names: Vec<&str> = out["profiles"]
        .as_array()
        .expect("profiles array")
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["agent_ro"]);

    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(OneRowMock),
        Some("agent_ro".to_owned()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
    )
    .with_profile_drain_state(drain);
    let err = dispatcher
        .dispatch("oracle_switch_profile", json!({ "profile": "rotated" }))
        .expect_err("removed profile is refused before reconnect");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert!(
        err.message.contains("not available"),
        "removed, hidden, and unknown names remain indistinguishable"
    );

    let current = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("failed switch does not replace active profile");
    assert_eq!(current["active_profile"], json!("agent_ro"));
}

#[test]
fn stale_lane_lease_cannot_bind_after_reload_advances_generation() {
    let before = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "prod"
        connect_string = "old:1521/svc"
        "#,
    )
    .expect("before config");
    let after = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "prod"
        connect_string = "new:1521/svc"
        "#,
    )
    .expect("after config");
    let state = ProfileDrainState::from_config(before.clone());
    let prepared = match state.admit_mcp_profile("prod", true) {
        ProfileGenerationAdmission::Ready(lease) => lease,
        other => panic!("old generation was not admitted: {other:?}"),
    };
    state
        .apply_config_reload_plan(&ConfigReloadPlan::between(&before, &after), &before, &after)
        .expect("reload applies before lane bind");

    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(OneRowMock),
        Some("prod".to_owned()),
        default_read_only_level(),
    );
    let error = match dispatcher.with_profile_generation_lease(state.clone(), prepared) {
        Ok(_) => panic!("stale connection preparation must not bind to the new generation"),
        Err(error) => error,
    };
    assert_eq!(error.error_class, ErrorClass::RuntimeStateRequired);
    assert!(error.message.contains("draining"));
    assert!(
        state.draining_profiles().is_empty(),
        "failed bind releases the final old-generation lease"
    );
}

#[test]
fn connection_diagnostics_report_exact_generation_without_config_secrets() {
    let before = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "prod"
        connect_string = "secret-old-host:1521/svc"
        credential_ref = "env:SECRET_PASSWORD"
        "#,
    )
    .expect("before config");
    let after = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "prod"
        connect_string = "secret-new-host:1521/svc"
        credential_ref = "env:ROTATED_SECRET_PASSWORD"
        "#,
    )
    .expect("after config");
    let state = ProfileDrainState::from_config(before.clone());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(OneRowMock),
        Some("prod".to_owned()),
        default_read_only_level(),
    )
    .with_profile_drain_state(state.clone());

    let current = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("current generation diagnostics");
    assert_eq!(current["active_profile"], json!("prod"));
    assert_eq!(current["profile_generation_active"], json!(true));
    assert_eq!(current["profile_generation"], json!(1));
    assert_eq!(current["profile_generation_draining"], json!(false));

    state
        .apply_config_reload_plan(&ConfigReloadPlan::between(&before, &after), &before, &after)
        .expect("reload applies");
    let stale = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("stale generation remains diagnosable");
    assert_eq!(stale["profile_generation"], json!(1));
    assert_eq!(stale["profile_generation_draining"], json!(true));
    let rendered = serde_json::to_string(&stale).expect("diagnostics json");
    for secret in [
        "secret-old-host",
        "secret-new-host",
        "SECRET_PASSWORD",
        "ROTATED_SECRET_PASSWORD",
    ] {
        assert!(!rendered.contains(secret), "diagnostics leaked {secret}");
    }
}

#[test]
fn lease_schedule_single_owner_no_mid_transaction_relet() {
    let before = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "prod"
        connect_string = "old:1521/svc"
        "#,
    )
    .expect("before config");
    let after = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "prod"
        connect_string = "new:1521/svc"
        "#,
    )
    .expect("after config");
    let state = ProfileDrainState::from_config(before.clone());
    let old = match state.admit_mcp_profile("prod", true) {
        ProfileGenerationAdmission::Ready(lease) => lease,
        other => panic!("initial owner was not admitted: {other:?}"),
    };
    state
        .apply_config_reload_plan(&ConfigReloadPlan::between(&before, &after), &before, &after)
        .expect("reload advances the generation");
    assert!(
        old.is_draining(),
        "the old owner must not be re-let mid-transaction"
    );
    assert!(
        state
            .commit_generation("prod", old.generation(), || ())
            .is_err(),
        "a retired generation must not commit after a re-let"
    );
    let fresh = match state.admit_mcp_profile("prod", true) {
        ProfileGenerationAdmission::Ready(lease) => lease,
        other => panic!("fresh owner was not admitted: {other:?}"),
    };
    assert_ne!(old.generation(), fresh.generation());
    drop(fresh);
    drop(old);
    assert!(
        state.draining_profiles().is_empty(),
        "released owners must not strand a drain"
    );
}

#[test]
fn lease_holder_panic_releases_immediately() {
    let state = ProfileDrainState::default();
    let panicking_state = state.clone();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _lease = match panicking_state.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("owner was not admitted: {other:?}"),
        };
        panic!("synthetic lease-holder panic");
    }));
    assert!(panic.is_err());
    assert!(
        state.draining_profiles().is_empty(),
        "drop during unwind releases the lease"
    );
    assert!(matches!(
        state.admit_mcp_profile("prod", true),
        ProfileGenerationAdmission::Ready(_)
    ));
}

#[test]
fn lease_events_emitted_once_without_sql_or_secrets() {
    struct LogWriter(Arc<Mutex<Vec<u8>>>);
    impl Write for LogWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let logs = Arc::new(Mutex::new(Vec::new()));
    let writer = Arc::clone(&logs);
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || LogWriter(Arc::clone(&writer)))
        .with_ansi(false)
        .finish();
    let _log_scope = tracing::subscriber::set_default(subscriber);
    let quarantine = SyncMutex::new(None);
    mark_connection_quarantined(
        &quarantine,
        AuditOutcome::UnknownDiscarded,
        "SELECT secret_bind FROM confidential_table",
    )
    .expect("first quarantine is recorded");
    mark_connection_quarantined(
        &quarantine,
        AuditOutcome::UnknownDiscarded,
        "another confidential statement",
    )
    .expect("additional evidence preserves the existing transition");
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let refusal = dispatcher
        .dispatch(
            "oracle_query",
            json!({"sql": "UPDATE confidential_table SET x = 'secret_bind'"}),
        )
        .expect_err("the read guard must refuse DML");
    assert!(matches!(
        refusal.error_class,
        ErrorClass::ForbiddenStatement | ErrorClass::OperatingLevelTooLow
    ));
    let state = ProfileDrainState::default();
    let lease = match state.admit_mcp_profile("prod", true) {
        ProfileGenerationAdmission::Ready(lease) => lease,
        other => panic!("owner was not admitted: {other:?}"),
    };
    drop(lease);
    emit_lease_event("lease.relet", "recoverable_quarantine");
    emit_lease_event("lease.expired", "request_finalization_timeout");

    let rendered =
        String::from_utf8(logs.lock().expect("log buffer").clone()).expect("trace output is utf8");
    for event in [
        "lease.quarantined",
        "lease.released",
        "lease.relet",
        "lease.expired",
        "guard.refused",
    ] {
        assert_eq!(rendered.matches(event).count(), 1, "{event}: {rendered}");
    }
    for forbidden in [
        "SELECT",
        "secret_bind",
        "confidential_table",
        "another confidential",
    ] {
        assert!(
            !rendered.contains(forbidden),
            "lifecycle event leaked {forbidden}: {rendered}"
        );
    }
}

#[test]
fn s5_active_drained_profile_refuses_non_diagnostic_work() {
    let drain = ProfileDrainState::default();
    drain.replace_draining_profiles(["old_profile"]);
    let dispatcher =
        OracleDispatcher::new_with_profile(Box::new(OneRowMock), Some("old_profile".to_owned()))
            .with_profile_drain_state(drain);

    let info = dispatcher
        .dispatch("oracle_connection_info", json!({}))
        .expect("diagnostic connection info remains available during drain");
    assert_eq!(info["active_profile"], json!("old_profile"));

    let err = dispatcher
        .dispatch("oracle_query", json!({ "sql": "select 1 from dual" }))
        .expect_err("drained profile refuses new work");
    assert_eq!(err.error_class, ErrorClass::RuntimeStateRequired);
    assert!(err.message.contains("draining"));
}

#[test]
fn e5_from_config_opt_out_hides_only_explicit_false() {
    // Per-profile opt-out: a zero-config / single-profile setup (no mcp_exposed
    // anywhere) yields AllowAll so every profile is reachable out of the box.
    let zero = OracleMcpConfig::from_toml_str(
        r#"
            [[profiles]]
            name = "only"
            connect_string = "db:1521/svc"
            "#,
    )
    .expect("valid config");
    let policy = McpExposurePolicy::from_config(&zero);
    assert!(
        matches!(policy, McpExposurePolicy::AllowAll),
        "nothing hidden -> expose all (usable out of the box)"
    );
    assert!(policy.is_exposed("only"));

    // Two profiles, neither hidden -> still AllowAll (`mcp_exposed = true` is a
    // no-op confirmation of the default; it does not segment).
    let both_default = OracleMcpConfig::from_toml_str(
        r#"
            [[profiles]]
            name = "agent_ro"
            connect_string = "ro:1521/svc"
            mcp_exposed = true

            [[profiles]]
            name = "dev"
            connect_string = "dev:1521/svc"
            "#,
    )
    .expect("valid config");
    let policy = McpExposurePolicy::from_config(&both_default);
    assert!(
        matches!(policy, McpExposurePolicy::AllowAll),
        "no profile hidden -> AllowAll regardless of an explicit = true"
    );
    assert!(policy.is_exposed("agent_ro"));
    assert!(policy.is_exposed("dev"));

    // The moment one profile sets `mcp_exposed = false`, ONLY that one is hidden;
    // the others stay reachable (no global flip).
    let one_hidden = OracleMcpConfig::from_toml_str(
        r#"
            [[profiles]]
            name = "agent_ro"
            connect_string = "ro:1521/svc"

            [[profiles]]
            name = "prod_admin"
            connect_string = "prod:1521/svc"
            mcp_exposed = false
            "#,
    )
    .expect("valid config");
    let policy = McpExposurePolicy::from_config(&one_hidden);
    assert!(matches!(policy, McpExposurePolicy::AllowList(_)));
    assert!(
        policy.is_exposed("agent_ro"),
        "an unflagged profile stays exposed even when another is hidden"
    );
    assert!(
        !policy.is_exposed("prod_admin"),
        "the explicitly hidden profile is unreachable"
    );
}

#[test]
fn compile_errors_can_default_to_current_schema() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let out = dispatcher
        .dispatch("oracle_compile_errors", json!({}))
        .expect("compile errors defaults owner");
    assert!(out["errors"].is_array());
}

#[test]
fn schema_inspect_can_default_to_current_schema() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let out = dispatcher
        .dispatch("oracle_schema_inspect", json!({}))
        .expect("schema inspect defaults owner");
    assert_eq!(out["owner"], json!("APP"));
    assert_eq!(out["max_rows"], json!(DEFAULT_SCHEMA_INSPECT_MAX_ROWS));
    assert!(out["objects"].is_array());
}

#[test]
fn get_schema_uses_compact_projection_and_a_server_owned_ceiling() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let out = dispatcher
        .dispatch("get_schema", json!({ "max_rows": usize::MAX }))
        .expect("compact get_schema alias succeeds");

    assert_eq!(out["owner"], json!("APP"));
    assert_eq!(out["max_rows"], json!(MAX_GET_SCHEMA_MAX_ROWS));
    assert_eq!(out["projection"], json!(["TABLE", "VIEW", "PACKAGE"]));
    assert_eq!(out["truncated"], json!(false));
    assert!(out["next_cursor"].is_null());
}

/// E4: a scripted mock that drives `oracle_search_objects` through dispatch,
/// returning SQL-shape-dependent rows so the detail levels and the
/// ALL_TABLES.NUM_ROWS path are exercised end-to-end.
struct SearchObjectsDispatchMock;

#[async_trait::async_trait(?Send)]
impl OracleConnection for SearchObjectsDispatchMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        _b: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        let row = |pairs: &[(&str, &str)]| OracleRow {
            columns: pairs
                .iter()
                .map(|(n, v)| {
                    (
                        (*n).to_owned(),
                        OracleCell::new("VARCHAR2", Some((*v).to_owned())),
                    )
                })
                .collect(),
        };
        if sql.contains("FROM SYS.all_objects") {
            return Ok(vec![row(&[
                ("OWNER", "APP"),
                ("OBJECT_NAME", "EMPLOYEES"),
                ("OBJECT_TYPE", "TABLE"),
                ("STATUS", "VALID"),
            ])]);
        }
        if sql.contains("all_col_comments") {
            return Ok(vec![row(&[
                ("COLUMN_NAME", "ID"),
                ("DATA_TYPE", "NUMBER"),
                ("NULLABLE", "N"),
            ])]);
        }
        if sql.contains("FROM SYS.all_tables") {
            return Ok(vec![row(&[
                ("NUM_ROWS", "999"),
                ("LAST_ANALYZED", "2026-06-01T00:00:00"),
            ])]);
        }
        if sql.contains("all_tab_statistics") {
            return Ok(vec![row(&[("STALE_STATS", "YES")])]);
        }
        if sql.contains("COUNT(*) AS column_count") {
            return Ok(vec![row(&[("COLUMN_COUNT", "1")])]);
        }
        if sql.contains("all_tab_comments") {
            return Ok(vec![row(&[("COMMENTS", "emp table")])]);
        }
        if sql.contains("FROM SYS.all_indexes") {
            return Ok(vec![row(&[
                ("INDEX_NAME", "EMP_PK"),
                ("UNIQUENESS", "UNIQUE"),
            ])]);
        }
        if sql.contains("all_ind_columns") {
            return Ok(vec![row(&[("COLUMN_NAME", "ID")])]);
        }
        Ok(Vec::new())
    }
    async fn execute(&self, _cx: &Cx, s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        // Generated dictionary reads may assert the transaction-level read-only
        // backstop. Any other execute remains a bug.
        if s == oraclemcp_guard::SET_TRANSACTION_READ_ONLY {
            return Ok(0);
        }
        panic!("oracle_search_objects must not execute non-backstop SQL: {s}");
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        panic!("oracle_search_objects must be read-only and never commit()");
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

#[test]
fn search_objects_detail_levels_and_truncation_through_dispatch() {
    let dispatcher = OracleDispatcher::new(Box::new(SearchObjectsDispatchMock));

    // names: identifiers only.
    let names = dispatcher
        .dispatch(
            "oracle_search_objects",
            json!({ "owner": "APP", "detail_level": "names" }),
        )
        .expect("names search");
    assert_eq!(names["detail_level"], json!("names"));
    assert_eq!(names["count"], json!(1));
    assert_eq!(names["results"][0]["object_name"], json!("EMPLOYEES"));
    assert!(names["results"][0].get("num_rows").is_none());
    assert!(names["results"][0].get("columns").is_none());

    // summary: ALL_TABLES.NUM_ROWS estimate + column count + comment, no columns.
    let summary = dispatcher
        .dispatch(
            "oracle_search_objects",
            json!({ "owner": "APP", "detail": "summary" }),
        )
        .expect("summary search");
    assert_eq!(summary["detail_level"], json!("summary"));
    assert_eq!(summary["results"][0]["num_rows"], json!(999));
    assert_eq!(summary["results"][0]["row_count_is_estimate"], json!(true));
    assert_eq!(summary["results"][0]["column_count"], json!(1));
    assert_eq!(summary["results"][0]["comment"], json!("emp table"));
    assert!(summary["results"][0].get("columns").is_none());

    // standard (default): + columns.
    let standard = dispatcher
        .dispatch("oracle_search_objects", json!({ "owner": "APP" }))
        .expect("standard search");
    assert_eq!(standard["detail_level"], json!("standard"));
    assert_eq!(standard["results"][0]["columns"][0]["name"], json!("ID"));
    assert!(standard["results"][0].get("indexes").is_none());

    // full: + indexes.
    let full = dispatcher
        .dispatch(
            "oracle_search_objects",
            json!({ "owner": "APP", "detail_level": "full" }),
        )
        .expect("full search");
    assert_eq!(full["results"][0]["indexes"][0]["name"], json!("EMP_PK"));

    // truncation: max_rows=1 with one returned row flags truncated=true.
    let capped = dispatcher
        .dispatch(
            "oracle_search_objects",
            json!({ "owner": "APP", "detail_level": "names", "max_rows": 1 }),
        )
        .expect("capped search");
    assert_eq!(capped["max_rows"], json!(1));
    assert_eq!(capped["truncated"], json!(true));

    // an unknown detail level is a structured invalid-arguments error.
    let bad = dispatcher
        .dispatch(
            "oracle_search_objects",
            json!({ "owner": "APP", "detail_level": "everything" }),
        )
        .expect_err("unknown detail level rejected");
    assert_eq!(bad.error_class, ErrorClass::InvalidArguments);
}

#[test]
fn search_objects_catalog_gated_stats_comment_and_count_are_preserved() {
    let dispatcher = OracleDispatcher::new(Box::new(SearchObjectsDispatchMock));
    let summary = dispatcher
        .dispatch(
            "oracle_search_objects",
            json!({"owner": "APP", "detail_level": "summary"}),
        )
        .expect("catalog-gated summary search");
    let table = &summary["results"][0];
    assert_eq!(table["column_count"], json!(1));
    assert_eq!(table["comment"], json!("emp table"));
    assert_eq!(table["num_rows"], json!(999));
    assert_eq!(table["last_analyzed"], json!("2026-06-01T00:00:00"));
    assert_eq!(table["row_count_is_estimate"], json!(true));
    assert_eq!(table["stats_stale"], json!(true));
}

#[derive(Default)]
struct OrientDispatchState {
    dictionary_reads: AtomicUsize,
}

struct OrientDispatchMock {
    state: Arc<OrientDispatchState>,
}

impl OrientDispatchMock {
    fn row(pairs: &[(&str, &str)]) -> OracleRow {
        OracleRow {
            columns: pairs
                .iter()
                .map(|(name, value)| {
                    (
                        (*name).to_owned(),
                        OracleCell::new("VARCHAR2", Some((*value).to_owned())),
                    )
                })
                .collect(),
        }
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for OrientDispatchMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        _binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if sql.contains("FROM SYS.all_tab_modifications") {
            self.state.dictionary_reads.fetch_add(1, Ordering::SeqCst);
            return Ok(vec![Self::row(&[
                ("OWNER", "APP"),
                ("OBJECT_NAME", "ORDERS"),
                ("INSERTS", "3"),
                ("UPDATES", "1"),
                ("DELETES", "1"),
                ("LAST_MODIFIED", "2026-07-13T12:00:00"),
                ("TRUNCATED", "NO"),
                ("DROP_SEGMENTS", "0"),
            ])]);
        }
        if sql.contains("o.last_ddl_time DESC") {
            self.state.dictionary_reads.fetch_add(1, Ordering::SeqCst);
            return Ok(vec![Self::row(&[
                ("OWNER", "APP"),
                ("OBJECT_NAME", "ORDERS"),
                ("OBJECT_TYPE", "TABLE"),
                ("LAST_DDL_TIME", "2026-07-13T12:05:00"),
            ])]);
        }
        if sql.contains("FROM SYS.all_constraints child") {
            self.state.dictionary_reads.fetch_add(1, Ordering::SeqCst);
            return Ok(vec![Self::row(&[
                ("CHILD_OWNER", "APP"),
                ("CHILD_TABLE", "ORDER_LINES"),
                ("CONSTRAINT_NAME", "ORDER_LINES_ORDER_FK"),
                ("PARENT_OWNER", "APP"),
                ("PARENT_TABLE", "ORDERS"),
                ("CHILD_COLUMN", "ORDER_ID"),
                ("PARENT_COLUMN", "ID"),
                ("COLUMN_POSITION", "1"),
            ])]);
        }
        if sql.contains("FROM SYS.all_objects") {
            self.state.dictionary_reads.fetch_add(1, Ordering::SeqCst);
            return Ok(vec![Self::row(&[
                ("OWNER", "APP"),
                ("OBJECT_NAME", "ORDERS"),
                ("OBJECT_TYPE", "TABLE"),
            ])]);
        }
        Ok(Vec::new())
    }

    async fn execute(&self, _cx: &Cx, sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        if sql == SET_TRANSACTION_READ_ONLY {
            return Ok(0);
        }
        panic!("oracle_orient must not execute non-backstop SQL: {sql}");
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        panic!("oracle_orient is read-only and never commits");
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

fn invalidate_orient_catalog(dispatcher: &OracleDispatcher) {
    RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds")
        .block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            let state = dispatcher
                .state
                .lock(&cx)
                .await
                .unwrap_or_else(|_| panic!("dispatcher state lock failed"));
            state.catalog_cache.invalidate(CatalogInvalidation::Ddl);
        });
}

#[test]
fn orient_assembles_selector_stable_snapshot_and_reloads_on_catalog_revision() {
    let state = Arc::new(OrientDispatchState::default());
    let dispatcher = OracleDispatcher::new_with_profile(
        Box::new(OrientDispatchMock {
            state: Arc::clone(&state),
        }),
        Some("app_ro".to_owned()),
    );

    let full = dispatcher
        .dispatch("oracle_orient", json!({ "owner": "app" }))
        .expect("full orient snapshot");
    assert_eq!(full["owner"], json!("APP"));
    assert_eq!(full["catalog_revision"], json!(1));
    assert_eq!(full["schema"][0]["object_name"], json!("ORDERS"));
    assert_eq!(
        full["fks"][0]["columns"][0]["child_column"],
        json!("ORDER_ID")
    );
    assert_eq!(full["hot_objects"][0]["changes_since_last_stats"], json!(5));
    assert_eq!(
        full["freshness"]["latest_dml_time"],
        json!("2026-07-13T12:00:00")
    );
    assert_eq!(
        full["freshness"]["latest_ddl_time"],
        json!("2026-07-13T12:05:00")
    );
    assert_eq!(full["recent_ddl"][0]["object_name"], json!("ORDERS"));
    assert_eq!(
        state.dictionary_reads.load(Ordering::SeqCst),
        4,
        "one cache miss invokes each bounded dictionary reader once"
    );

    let capped = dispatcher
        .dispatch("oracle_orient", json!({ "owner": "APP", "max_rows": 1 }))
        .expect("explicit orient cap is accepted");
    assert_eq!(capped["max_rows"], json!(1));
    assert_eq!(
        capped["truncated"],
        json!(false),
        "one returned row does not prove an omitted row exists"
    );
    assert!(capped["next_cursor"].is_null());

    let client_max = dispatcher
        .dispatch(
            "oracle_orient",
            json!({ "owner": "APP", "max_rows": usize::MAX }),
        )
        .expect("a client maximum is clamped to the server ceiling");
    assert_eq!(client_max["max_rows"], json!(MAX_ORIENT_MAX_ROWS));

    let selected = dispatcher
        .dispatch(
            "oracle_orient",
            json!({ "owner": "APP", "include": ["freshness", "hot"] }),
        )
        .expect("selector projects the cached full snapshot");
    assert!(selected.get("schema").is_none());
    assert!(selected.get("fks").is_none());
    assert!(selected.get("recent_ddl").is_none());
    assert!(selected["hot_objects"].is_array());
    assert!(selected["freshness"].is_object());
    assert_eq!(
        state.dictionary_reads.load(Ordering::SeqCst),
        12,
        "include selectors must not create stale independent cache fragments"
    );

    let invalid = dispatcher
        .dispatch("oracle_orient", json!({ "include": ["unknown"] }))
        .expect_err("unknown orient section is refused before dictionary I/O");
    assert_eq!(invalid.error_class, ErrorClass::InvalidArguments);
    assert_eq!(state.dictionary_reads.load(Ordering::SeqCst), 12);

    invalidate_orient_catalog(&dispatcher);
    let refreshed = dispatcher
        .dispatch(
            "oracle_orient",
            json!({ "owner": "APP", "include": ["schema"] }),
        )
        .expect("catalog revision causes an orient cache miss");
    assert_eq!(refreshed["catalog_revision"], json!(2));
    assert_eq!(
        state.dictionary_reads.load(Ordering::SeqCst),
        16,
        "the new catalog generation never reuses prior snapshot evidence"
    );
}

#[test]
fn list_schemas_accepts_filter_and_limit_alias() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let out = dispatcher
        .dispatch("list_schemas", json!({ "name_like": "app%", "limit": 10 }))
        .expect("schema listing accepts filter and limit alias");
    assert_eq!(out["name_like"], json!("app%"));
    assert_eq!(out["max_rows"], json!(10));
    assert!(out["schemas"].is_array());
    assert_eq!(out["schemas"][0]["SCHEMA_NAME"], json!("APP"));
    assert_eq!(out["schemas"][0]["OBJECT_COUNT"], json!("42"));
}

#[test]
fn schema_inspect_accepts_all_owners_and_limit_alias() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let out = dispatcher
        .dispatch(
            "oracle_schema_inspect",
            json!({ "owner": "*", "object_type": "PACKAGE", "name_like": "emp%", "limit": 5 }),
        )
        .expect("schema inspect accepts all-owner filters");
    assert_eq!(out["owner"], json!("*"));
    assert_eq!(out["object_type"], json!("PACKAGE"));
    assert_eq!(out["name_like"], json!("emp%"));
    assert_eq!(out["max_rows"], json!(5));
}

#[test]
fn describe_object_helpers_default_owner_and_accept_legacy_aliases() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let index = dispatcher
        .dispatch("oracle_describe_index", json!({ "index_name": "EMP_IX" }))
        .expect("index description defaults owner");
    assert_eq!(index["owner"], json!("APP"));
    assert!(index["index"].is_object());
    assert!(index["columns"].is_array());
    assert!(index["expressions"].is_array());

    let trigger = dispatcher
        .dispatch(
            "oracle_describe_trigger",
            json!({ "trigger_name": "EMP_BIU" }),
        )
        .expect("trigger description defaults owner");
    assert_eq!(trigger["owner"], json!("APP"));
    assert!(trigger["trigger"].is_object());

    let view = dispatcher
        .dispatch("oracle_describe_view", json!({ "view_name": "EMP_V" }))
        .expect("view description defaults owner");
    assert_eq!(view["owner"], json!("APP"));
    assert!(view["view"].is_object());
    assert!(view["columns"].is_array());
}

#[test]
fn dictionary_tools_accept_default_owner_qualified_names_and_aliases() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));

    let described = dispatcher
        .dispatch("oracle_describe", json!({ "table_name": "APP.EMPLOYEES" }))
        .expect("describe accepts table_name alias and qualified table");
    assert_eq!(described["owner"], json!("APP"));
    assert_eq!(described["table"], json!("EMPLOYEES"));
    assert!(described["columns"].is_array());
    assert!(described["constraints"].is_array());

    let ddl = dispatcher
        .dispatch(
            "oracle_get_ddl",
            json!({ "object_type": "TABLE", "object_name": "APP.EMPLOYEES" }),
        )
        .expect("ddl accepts object_name alias and qualified name");
    assert_eq!(ddl["owner"], json!("APP"));
    assert_eq!(ddl["name"], json!("EMPLOYEES"));
    assert_eq!(ddl["ddl"], json!("CREATE TABLE ..."));

    let source = dispatcher
        .dispatch(
            "oracle_get_source",
            json!({ "object_type": "PACKAGE", "object_name": "APP.EMP_API" }),
        )
        .expect("source accepts object_name alias and qualified name");
    assert_eq!(source["source"]["owner"], json!("APP"));
    assert_eq!(source["source"]["name"], json!("EMP_API"));

    let sample = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({ "table_name": "APP.EMPLOYEES", "limit": 2 }),
        )
        .expect("sample accepts table_name/limit aliases and qualified table");
    assert_eq!(sample["owner"], json!("APP"));
    assert_eq!(sample["table"], json!("EMPLOYEES"));
    assert_eq!(sample["row_count"], json!(1));

    let clob = dispatcher
        .dispatch(
            "oracle_read_clob",
            json!({ "table": "APP.DOCS", "clob_col": "BODY", "pk_col": "ID", "pk_val": "42" }),
        )
        .expect("read_clob accepts old argument aliases");
    assert_eq!(clob["clob"]["owner"], json!("APP"));
    assert_eq!(clob["clob"]["table"], json!("DOCS"));

    let errors = dispatcher
        .dispatch("oracle_compile_errors", json!({ "object_name": "APP.PKG" }))
        .expect("compile errors accepts object_name alias and qualified name");
    assert_eq!(errors["owner"], json!("APP"));
    assert_eq!(errors["name"], json!("PKG"));
    assert!(errors["errors"].is_array());

    let matches = dispatcher
        .dispatch("oracle_search_source", json!({ "needle": "commit" }))
        .expect("search source defaults owner");
    assert_eq!(matches["owner"], json!("APP"));
    assert!(matches["matches"].is_array());

    let all_matches = dispatcher
        .dispatch(
            "oracle_search_source",
            json!({
                "owner": "*",
                "needle": "commit",
                "object_type": "PACKAGE_BODY",
                "name_like": "emp%",
                "limit": 999999
            }),
        )
        .expect("search source accepts all-owner, scope filters, and limit alias");
    assert_eq!(all_matches["owner"], json!("*"));
    assert_eq!(all_matches["object_type"], json!("PACKAGE_BODY"));
    assert_eq!(all_matches["name_like"], json!("emp%"));
    assert_eq!(all_matches["max_rows"], json!(5000));

    let plscope = dispatcher
        .dispatch(
            "oracle_plscope_inspect",
            json!({ "object_name": "APP.PKG" }),
        )
        .expect("plscope inspect accepts object_name alias and qualified name");
    assert_eq!(plscope["owner"], json!("APP"));
    assert_eq!(plscope["name"], json!("PKG"));
    assert!(plscope["identifiers"].is_array());
    assert!(plscope["statements"].is_array());
}

#[test]
fn sample_rows_reports_truncation_only_when_an_extra_row_exists() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));

    let capped = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({ "owner": "APP", "table": "TWO_ROWS", "max_rows": 1 }),
        )
        .expect("sample returns its requested row cap");
    assert_eq!(capped["row_count"], json!(1));
    assert_eq!(capped["rows"], json!([{ "ID": "1", "LABEL": "row-1" }]));
    assert_eq!(capped["truncated"], json!(true));

    let exact = dispatcher
        .dispatch(
            "oracle_sample_rows",
            json!({ "owner": "APP", "table": "TWO_ROWS", "max_rows": 2 }),
        )
        .expect("a result exactly at the requested cap is complete");
    assert_eq!(exact["row_count"], json!(2));
    assert_eq!(exact["truncated"], json!(false));
}

#[test]
fn oracle_describe_not_visible_returns_structured_not_found_with_next_actions() {
    let state = Arc::new(DescribeCatalogState::default());
    let dispatcher = OracleDispatcher::new(Box::new(DescribeCatalogMock {
        state: Arc::clone(&state),
        columns: Vec::new(),
        view_exists: false,
    }));

    let error = dispatcher
        .dispatch(
            "oracle_describe",
            json!({ "owner": "APP", "table": "MISSING_TABLE" }),
        )
        .expect_err("an empty ALL_TAB_COLUMNS result is not a successful description");

    assert_eq!(error.error_class, ErrorClass::ObjectNotFound);
    assert_eq!(
        error.suggested_tool.as_deref(),
        Some("oracle_schema_inspect")
    );
    assert!(
        error
            .next_steps
            .iter()
            .any(|step| step.contains("oracle_schema_inspect")),
        "not-found describe response must tell the caller how to recover: {error:?}"
    );
    assert!(
        error.message.contains("not found or is not visible"),
        "the response must not disguise catalog invisibility as an empty description: {error:?}"
    );
    let calls = state.calls.lock().expect("describe catalog call mutex");
    assert_eq!(calls.len(), 2);
    assert!(calls[0].0.contains("FROM SYS.all_tab_columns"));
    assert!(calls[0].0.contains("DATA_DEFAULT_VC"));
    assert!(calls[0].1.is_empty());
    assert!(calls[1].0.contains("FROM SYS.all_tab_cols"));
    assert_eq!(
        calls[1].1,
        vec![
            OracleBind::String("APP".to_owned()),
            OracleBind::String("MISSING_TABLE".to_owned()),
        ]
    );
}

#[test]
fn oracle_describe_unresolved_synonym_returns_structured_not_found() {
    let dispatcher = OracleDispatcher::new(Box::new(DescribeCatalogMock {
        state: Arc::new(DescribeCatalogState::default()),
        columns: Vec::new(),
        view_exists: false,
    }));

    let error = dispatcher
        .dispatch("oracle_describe", json!({ "table": "MISSING_SYNONYM" }))
        .expect_err("an unresolved synonym cannot be represented as empty metadata");

    assert_eq!(error.error_class, ErrorClass::ObjectNotFound);
    assert!(error.message.contains("APP.MISSING_SYNONYM"));
}

#[test]
fn oracle_describe_preserves_double_quoted_identifier_case() {
    let state = Arc::new(DescribeCatalogState::default());
    let dispatcher = OracleDispatcher::new(Box::new(DescribeCatalogMock {
        state: Arc::clone(&state),
        columns: vec![OracleRow {
            columns: vec![(
                "COLUMN_NAME".to_owned(),
                OracleCell::new("VARCHAR2", Some("id".to_owned())),
            )],
        }],
        view_exists: false,
    }));

    let description = dispatcher
        .dispatch(
            "oracle_describe",
            json!({ "owner": "\"AppOwner\"", "table": "\"camelCase\"" }),
        )
        .expect("quoted lower-case identifiers retain their dictionary case");

    assert_eq!(description["owner"], json!("AppOwner"));
    assert_eq!(description["table"], json!("camelCase"));
    let calls = state.calls.lock().expect("describe catalog call mutex");
    assert_eq!(calls.len(), 3);
    assert!(calls[0].0.contains("FROM SYS.all_tab_columns"));
    assert!(calls[0].0.contains("DATA_DEFAULT_VC"));
    assert!(calls[0].1.is_empty());
    assert!(
        calls[1]
            .0
            .contains("CAST(NULL AS VARCHAR2(4000)) AS data_default")
    );
    assert_eq!(
        calls[1].1,
        vec![
            OracleBind::String("AppOwner".to_owned()),
            OracleBind::String("camelCase".to_owned()),
        ]
    );
}

#[test]
fn oracle_describe_and_describe_view_preserve_column_generation_flags() {
    let state = Arc::new(DescribeCatalogState::default());
    let dispatcher = OracleDispatcher::new(Box::new(DescribeCatalogMock {
        state: Arc::clone(&state),
        columns: vec![OracleRow {
            columns: vec![
                (
                    "COLUMN_NAME".to_owned(),
                    OracleCell::new("VARCHAR2", Some("TWICE".to_owned())),
                ),
                (
                    "VIRTUAL_COLUMN".to_owned(),
                    OracleCell::new("VARCHAR2", Some("YES".to_owned())),
                ),
                (
                    "HIDDEN_COLUMN".to_owned(),
                    OracleCell::new("VARCHAR2", Some("NO".to_owned())),
                ),
                (
                    "USER_GENERATED".to_owned(),
                    OracleCell::new("VARCHAR2", Some("YES".to_owned())),
                ),
            ],
        }],
        view_exists: true,
    }));

    let table = dispatcher
        .dispatch("oracle_describe", json!({ "owner": "APP", "table": "T" }))
        .expect("table describe returns per-column catalog flags");
    let view = dispatcher
        .dispatch(
            "oracle_describe_view",
            json!({ "owner": "APP", "name": "V" }),
        )
        .expect("view describe returns per-column catalog flags");

    assert_eq!(table["columns"][0]["VIRTUAL_COLUMN"], json!("YES"));
    assert_eq!(table["columns"][0]["HIDDEN_COLUMN"], json!("NO"));
    assert_eq!(table["columns"][0]["USER_GENERATED"], json!("YES"));
    assert_eq!(view["columns"], table["columns"]);
}

#[test]
fn oracle_describe_view_missing_object_stays_typed_not_found() {
    let dispatcher = OracleDispatcher::new(Box::new(DescribeCatalogMock {
        state: Arc::new(DescribeCatalogState::default()),
        columns: Vec::new(),
        view_exists: false,
    }));

    let error = dispatcher
        .dispatch(
            "oracle_describe_view",
            json!({ "owner": "APP", "name": "V" }),
        )
        .expect_err("a view absent from ALL_VIEWS remains a typed not-found");

    assert_eq!(error.error_class, ErrorClass::ObjectNotFound);
    assert!(error.message.contains("view APP.V was not found"));
}

#[test]
fn get_source_without_object_type_returns_all_visible_sources() {
    let dispatcher = OracleDispatcher::new(Box::new(SourceLookupMock));
    let out = dispatcher
        .dispatch("oracle_get_source", json!({ "name": "EMP_API" }))
        .expect("source lookup can infer visible source types");
    assert_eq!(out["owner"], json!("APP"));
    assert_eq!(out["name"], json!("EMP_API"));
    assert_eq!(out["source_count"], json!(2));
    assert_eq!(out["sources"][0]["object_type"], json!("PACKAGE"));
    assert_eq!(out["sources"][1]["object_type"], json!("PACKAGE BODY"));
}

#[test]
fn get_source_reports_returned_line_range_and_refuses_outside_it() {
    let dispatcher = OracleDispatcher::new(Box::new(RangeSourceMock));
    let out = dispatcher
        .dispatch(
            "oracle_get_source",
            json!({
                "name": "EMP_API",
                "object_type": "PACKAGE",
                "from_line": 40,
                "to_line": 48,
            }),
        )
        .expect("source range fetch is accepted");
    assert_eq!(out["range"]["requested"]["from_line"], json!(40));
    assert_eq!(out["range"]["requested"]["to_line"], json!(48));
    assert_eq!(out["range"]["returned"]["from_line"], json!(40));
    assert_eq!(out["range"]["returned"]["to_line"], json!(42));

    let err = dispatcher
        .dispatch(
            "oracle_get_source",
            json!({
                "name": "EMP_API",
                "object_type": "PACKAGE",
                "from_line": 48,
                "to_line": 40,
            }),
        )
        .expect_err("backwards source range is refused");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert!(err.message.contains("from_line must not exceed to_line"));

    let err = dispatcher
        .dispatch(
            "oracle_get_source",
            json!({
                "name": "EMP_API",
                "object_type": "PACKAGE",
                "from_line": 150,
                "to_line": 200,
            }),
        )
        .expect_err("an out-of-range source request is refused, not an empty success");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert!(err.message.contains("requested source range"), "{err:?}");
    assert_eq!(err.suggested_tool.as_deref(), Some("oracle_search_source"));
}

#[test]
fn source_search_line_cap_keeps_line_metadata_and_marks_truncation() {
    let rows = [OracleRow {
        columns: vec![
            (
                "LINE".to_owned(),
                OracleCell::new("NUMBER", Some("42".to_owned())),
            ),
            (
                "TEXT".to_owned(),
                OracleCell::new("VARCHAR2", Some("abcdefghij0123456789".to_owned())),
            ),
        ],
    }];

    let (matches, truncated_lines) = source_search_rows_to_json(&rows, 16);
    assert_eq!(truncated_lines, 1);
    assert_eq!(matches[0]["LINE"], json!("42"));
    assert_eq!(matches[0]["TEXT"], json!("abc… [truncated]"));
    assert_eq!(matches[0]["TEXT_TRUNCATED"], json!(true));
    assert_eq!(matches[0]["TEXT_CHAR_COUNT"], json!(20));
}

#[test]
fn source_search_default_line_cap_bounds_and_marks_an_overlong_line() {
    let original = "x".repeat(DEFAULT_SEARCH_MAX_LINE_CHARS.saturating_add(1));
    let rows = [OracleRow {
        columns: vec![
            (
                "LINE".to_owned(),
                OracleCell::new("NUMBER", Some("73".to_owned())),
            ),
            (
                "TEXT".to_owned(),
                OracleCell::new("VARCHAR2", Some(original.clone())),
            ),
        ],
    }];

    let (matches, truncated_lines) =
        source_search_rows_to_json(&rows, DEFAULT_SEARCH_MAX_LINE_CHARS);
    let text = matches[0]["TEXT"].as_str().expect("text is retained");
    assert_eq!(truncated_lines, 1);
    assert_eq!(text.chars().count(), DEFAULT_SEARCH_MAX_LINE_CHARS);
    assert!(text.ends_with(SOURCE_SEARCH_LINE_TRUNCATION_MARKER));
    assert_eq!(matches[0]["TEXT_TRUNCATED"], json!(true));
    assert_eq!(
        matches[0]["TEXT_CHAR_COUNT"],
        json!(original.chars().count())
    );
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn patch_source_preview_requires_unique_match_and_returns_confirmation() {
    assert_engine_free_compile_counterpart(&[(
        "oracle_patch_source",
        json!({"owner": "APP", "name": "EMP_API", "object_type": "PACKAGE_BODY", "old_text": "NULL", "new_text": "NULL /* patched */"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn patch_source_preview_requires_unique_match_and_returns_confirmation() {
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(SourceLookupMock),
        Some("dev".to_owned()),
        ddl_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(SourceLookupMock)) })),
    );
    let out = dispatcher
        .dispatch(
            "oracle_patch_source",
            json!({
                "owner": "APP",
                "name": "EMP_API",
                "object_type": "PACKAGE_BODY",
                "old_text": "NULL",
                "new_text": "NULL /* patched */",
            }),
        )
        .expect("patch preview succeeds");
    assert_eq!(out["applied"], json!(false));
    assert_eq!(out["preview"], json!(true));
    assert_eq!(out["source_kind"], json!("all_source"));
    assert_eq!(out["object_type"], json!("PACKAGE BODY"));
    assert_eq!(out["match_count"], json!(1));
    assert_eq!(out["diff"]["start_line"], json!(2));
    assert!(
        out["patched_ddl_preview"]["text"]
            .as_str()
            .expect("preview text")
            .contains("CREATE OR REPLACE PACKAGE BODY APP.EMP_API")
    );
    assert_eq!(out["confirmation"]["tool"], json!("oracle_patch_source"));
    assert_eq!(out["next_actions"][0]["tool"], json!("oracle_patch_source"));
    assert!(
        out.get("patch_guard_note").is_none(),
        "package/type bodies use the central classifier, not a patch-only balance override"
    );

    let patched_ddl = out["patched_ddl_preview"]["text"]
        .as_str()
        .expect("complete patched DDL preview");
    let direct = dispatcher
        .dispatch(
            "oracle_create_or_replace",
            json!({ "source_code": patched_ddl }),
        )
        .expect("the same stored body previews through create-or-replace");
    for field in ["danger", "required_level", "gate_decision", "reason"] {
        assert_eq!(
            out[field], direct[field],
            "patch and create-or-replace must share the {field} decision"
        );
    }

    let err = dispatcher
        .dispatch(
            "oracle_patch_source",
            json!({
                "owner": "APP",
                "name": "EMP_API",
                "object_type": "PACKAGE_BODY",
                "old_text": "EMP_API",
                "new_text": "EMP_API2",
            }),
        )
        .expect_err("duplicate exact match is rejected");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert!(err.message.contains("matches more than once"));

    let blocked = dispatcher
        .dispatch(
            "oracle_patch_source",
            json!({
                "owner": "APP",
                "name": "EMP_API",
                "object_type": "PACKAGE_BODY",
                "old_text": "NULL",
                "new_text": "EXECUTE/**/IMMEDIATE 'DROP TABLE T'",
            }),
        )
        .expect("unsafe patch previews but does not mint confirmation");
    assert_eq!(blocked["gate_decision"], json!("blocked"));
    assert_eq!(blocked["confirmation"], Value::Null);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn patch_type_body_and_create_or_replace_share_guard_decision() {
    assert_engine_free_compile_counterpart(&[
        (
            "oracle_patch_source",
            json!({"owner": "APP", "name": "EMPLOYEE_T", "object_type": "TYPE_BODY", "old_text": "NULL", "new_text": "SELF.id := SELF.id"}),
        ),
        (
            "oracle_create_or_replace",
            json!({"source_code":"CREATE OR REPLACE TYPE BODY APP.EMPLOYEE_T AS MEMBER PROCEDURE P IS BEGIN SELF.id := SELF.id; END; END;"}),
        ),
    ]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn patch_type_body_and_create_or_replace_share_guard_decision() {
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(SourceLookupMock),
        Some("dev".to_owned()),
        ddl_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(SourceLookupMock)) })),
    );
    let patch = dispatcher
        .dispatch(
            "oracle_patch_source",
            json!({
                "owner": "APP",
                "name": "EMPLOYEE_T",
                "object_type": "TYPE_BODY",
                "old_text": "NULL",
                "new_text": "SELF.id := SELF.id",
            }),
        )
        .expect("valid type-body patch previews");
    assert_eq!(patch["object_type"], json!("TYPE BODY"));
    let patched_ddl = patch["patched_ddl_preview"]["text"]
        .as_str()
        .expect("complete patched type-body DDL");
    let direct = dispatcher
        .dispatch(
            "oracle_create_or_replace",
            json!({ "source_code": patched_ddl }),
        )
        .expect("the same type body previews directly");
    for field in ["danger", "required_level", "gate_decision", "reason"] {
        assert_eq!(
            patch[field], direct[field],
            "TYPE BODY patch/create parity drifted for {field}"
        );
    }
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn patch_source_execute_refetches_and_uses_create_or_replace_gate() {
    assert_engine_free_compile_counterpart(&[(
        "oracle_patch_source",
        json!({"owner": "APP", "name": "EMP_API", "object_type": "PACKAGE_BODY", "old_text": "NULL", "new_text": "NULL /* patched */"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn patch_source_execute_refetches_and_uses_create_or_replace_gate() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
    );
    let preview_args = json!({
        "owner": "APP",
        "name": "EMP_API",
        "object_type": "PACKAGE_BODY",
        "old_text": "NULL",
        "new_text": "NULL /* patched */",
    });
    let preview = dispatcher
        .dispatch("oracle_patch_source", preview_args.clone())
        .expect("patch preview succeeds");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm grant")
        .to_owned();
    let mut execute_args = preview_args;
    execute_args["execute"] = json!(true);
    execute_args["confirm"] = json!(confirm);

    let out = dispatcher
        .dispatch("oracle_patch_source", execute_args)
        .expect("patch execute succeeds");
    assert_eq!(out["applied"], json!(true));
    assert_eq!(out["patch_tool"], json!("oracle_patch_source"));
    let executed = state.executed.lock().expect("executed SQL");
    assert_eq!(executed.len(), 1);
    assert!(
        executed[0]
            .0
            .contains("CREATE OR REPLACE PACKAGE BODY APP.EMP_API")
    );
    assert!(executed[0].0.contains("BEGIN NULL /* patched */; END;"));
    assert_eq!(state.commits.load(Ordering::SeqCst), 1);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn patch_view_alias_defaults_to_view_ddl() {
    assert_engine_free_compile_counterpart(&[("patch_view", args_for("patch_view"))]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn patch_view_alias_defaults_to_view_ddl() {
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        ddl_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
    );
    let out = dispatcher
        .dispatch("patch_view", args_for("patch_view"))
        .expect("patch_view defaults object_type");
    assert_eq!(out["preview"], json!(true));
    assert_eq!(out["object_type"], json!("VIEW"));
    assert_eq!(out["source_kind"], json!("dbms_metadata"));
    assert_eq!(out["confirmation"]["tool"], json!("patch_view"));
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn read_patch_preview_lists_and_reads_last_preview() {
    let (dispatcher, calls) = engine_free_source_dispatcher();
    assert_engine_free_compile_requests(
        &dispatcher,
        &calls,
        "patch_package",
        json!({"owner":"APP","object_name":"EMP_API","search_text":"NULL","replacement":"NULL /* patched */"}),
    );
    let out = dispatcher
        .dispatch("read_patch_preview", json!({}))
        .expect("refused patch leaves readable empty cache");
    assert_eq!(out["preview_available"], false);
    assert_eq!(out["preview_count"], 0);
    assert_eq!(calls.writes.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn read_patch_preview_lists_and_reads_last_preview() {
    let dispatcher = OracleDispatcher::new_switchable(
        Box::new(SourceLookupMock),
        Some("dev".to_owned()),
        ddl_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(SourceLookupMock)) })),
    );

    let empty = dispatcher
        .dispatch("read_patch_preview", json!({}))
        .expect("empty preview cache is readable");
    assert_eq!(empty["preview_available"], json!(false));
    assert_eq!(empty["preview_count"], json!(0));

    dispatcher
        .dispatch(
            "patch_package",
            json!({
                "owner": "APP",
                "object_name": "EMP_API",
                "search_text": "NULL",
                "replacement": "NULL /* patched */",
            }),
        )
        .expect("patch preview is remembered");

    let listed = dispatcher
        .dispatch("read_patch_preview", json!({}))
        .expect("preview list is readable");
    assert_eq!(listed["preview_available"], json!(true));
    assert_eq!(listed["preview_count"], json!(1));
    assert_eq!(listed["previews"][0]["name"], json!("EMP_API"));

    let read = dispatcher
        .dispatch(
            "read_patch_preview",
            json!({ "name": "EMP_API", "max_chars": 50 }),
        )
        .expect("remembered preview is readable");
    assert_eq!(read["preview_available"], json!(true));
    assert_eq!(read["patch_tool"], json!("patch_package"));
    assert_eq!(read["ddl_preview"]["truncated"], json!(true));
    assert!(
        read["ddl_preview"]["text"]
            .as_str()
            .expect("preview text")
            .starts_with("CREATE OR REPLACE PACKAGE BODY APP.EMP_API")
    );
}

#[test]
fn conflicting_owner_and_qualified_name_is_invalid_arguments() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let err = dispatcher
        .dispatch(
            "oracle_get_ddl",
            json!({ "object_type": "TABLE", "owner": "HR", "name": "APP.EMPLOYEES" }),
        )
        .expect_err("conflicting owners rejected");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
}

#[test]
fn unknown_tool_is_invalid_arguments() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let err = dispatcher
        .dispatch("oracle_nonexistent", json!({}))
        .expect_err("unknown tool errors");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
}

#[test]
fn custom_read_only_tool_dispatches_with_named_binds() {
    let defs = oraclemcp_core::parse_tools_file(
        r#"
            [[tool]]
            name = "app_customer_lookup"
            description = "Lookup a customer row by id"
            sql = "SELECT id, name FROM app_customers WHERE id = :id"
            output_mode = "rows"

            [[tool.params]]
            name = "id"
            type = "integer"
            required = true
            description = "Customer id"
            "#,
    )
    .expect("custom tool parses");
    let loaded = oraclemcp_core::load_tools(
        &defs,
        &Classifier::engine_free_baseline(ClassifierConfig::new()),
        OperatingLevel::ReadOnly,
    )
    .expect("custom tool loads");
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        CustomToolCatalog::new(loaded),
        None,
    );

    let out = dispatcher
        .dispatch("app_customer_lookup", json!({ "id": 7 }))
        .expect("custom tool dispatches");
    assert_eq!(out["row_count"], json!(1));
    assert_eq!(out["rows"][0]["OBJECT_NAME"], json!("EMPLOYEES"));
}

#[test]
fn custom_read_tool_refuses_fga_handler_before_application_sql() {
    let defs = oraclemcp_core::parse_tools_file(
        r#"
            [[tool]]
            name = "app_order_lookup"
            description = "Lookup one order"
            sql = "SELECT id FROM APP.ORDERS WHERE id = :id"
            output_mode = "rows"

            [[tool.params]]
            name = "id"
            type = "integer"
            required = true
            description = "Order id"
            "#,
    )
    .expect("custom tool parses");
    let loaded = oraclemcp_core::load_tools(
        &defs,
        &Classifier::engine_free_baseline(ClassifierConfig::new()),
        OperatingLevel::ReadOnly,
    )
    .expect("custom tool loads");
    let state = Arc::new(SemanticGuardState::default());
    *state.fga_handler_table.lock().expect("FGA fixture lock") = Some("ORDERS".to_owned());
    let connector_state = Arc::clone(&state);
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools(
        Box::new(SemanticGuardMock {
            state: Arc::clone(&state),
        }),
        Some("dev".to_owned()),
        default_read_only_level(),
        Arc::new(move |_cx, _profile| {
            let state = Arc::clone(&connector_state);
            Box::pin(async move { Ok(session_bundle(SemanticGuardMock { state })) })
        }),
        CustomToolCatalog::new(loaded),
        None,
    );

    let error = dispatcher
        .dispatch("app_order_lookup", json!({"id": 7}))
        .expect_err("custom read must use the executor's FGA proof");
    assert_eq!(error.error_class, ErrorClass::ForbiddenStatement);
    assert_eq!(
        error
            .structured_reason
            .as_ref()
            .and_then(|reason| reason.offending_construct.as_deref()),
        Some("fga_handler_autonomous")
    );
    let caller_queries = state.caller_queries.load(Ordering::SeqCst);
    assert_eq!(caller_queries, 0);
    write_executor_test_artifact(
        "custom_read_tool_refuses_fga_handler_before_application_sql",
        &[json!({
            "case_id": "custom_read_tool_refuses_fga_handler_before_application_sql",
            "expected": {"error_class": "ForbiddenStatement", "reason": "fga_handler_autonomous", "caller_queries": 0},
            "actual": {
                "error_class": format!("{:?}", error.error_class),
                "reason": error.structured_reason.as_ref().and_then(|reason| reason.offending_construct.as_deref()),
                "caller_queries": caller_queries,
            },
        })],
    );
}

#[test]
fn custom_tool_default_edition_flip_refused() {
    let definitions = oraclemcp_core::parse_tools_file(
        r#"
            [[tool]]
            name = "app_flip_default_edition"
            description = "Attempt a database default edition flip"
            sql = "ALTER DATABASE DEFAULT EDITION = NEXT_ED"
            output_mode = "rows"
            "#,
    )
    .expect("synthetic custom tool parses");
    let error = oraclemcp_core::load_tools(
        &definitions,
        &Classifier::engine_free_baseline(ClassifierConfig::new()),
        OperatingLevel::Admin,
    )
    .expect_err("operator-only SQL cannot be registered as an agent tool");
    assert!(
        error.to_string().contains("operator") || error.to_string().contains("forbidden"),
        "custom tool refusal must explain the classifier decision: {error:?}"
    );
}

#[test]
fn custom_tool_write_uses_runtime_level_refusal_before_db() {
    let defs = oraclemcp_core::parse_tools_file(
        r#"
            [[tool]]
            name = "app_customer_set_name"
            description = "Update a customer name"
            sql = "UPDATE app_customers SET name = :name WHERE id = :id"
            output_mode = "rows"

            [[tool.params]]
            name = "id"
            type = "integer"
            required = true
            description = "Customer id"

            [[tool.params]]
            name = "name"
            type = "string"
            required = true
            description = "Customer name"
            "#,
    )
    .expect("custom tool parses");
    let loaded = oraclemcp_core::load_tools(
        &defs,
        &Classifier::engine_free_baseline(ClassifierConfig::new()),
        OperatingLevel::ReadWrite,
    )
    .expect("write custom tool loads on writable profile ceiling");
    assert_eq!(loaded[0].required_level, OperatingLevel::ReadWrite);

    let state = std::sync::Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools(
        Box::new(ExecRecordingMock {
            state: std::sync::Arc::clone(&state),
            rows_affected: 0,
        }),
        Some("dev".to_owned()),
        default_read_only_level(),
        std::sync::Arc::new(|_cx, _profile| {
            Box::pin(async move { Ok(session_bundle(OneRowMock)) })
        }),
        CustomToolCatalog::new(loaded),
        None,
    );

    let err = dispatcher
        .dispatch("app_customer_set_name", json!({ "id": 7, "name": "Acme" }))
        .expect_err("write custom tool should not execute on read-only surface");
    assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow);
    assert!(
        err.message.contains("requires READ_WRITE"),
        "unexpected refusal message: {}",
        err.message
    );
    assert!(
        state.executed.lock().expect("executed mutex").is_empty(),
        "refused custom write tool must not execute"
    );
    assert!(
        state.queried.lock().expect("queried mutex").is_empty(),
        "refused custom write tool must not query"
    );
}

#[test]
fn custom_tool_write_runs_with_confirmation_on_writable_profile() {
    let defs = oraclemcp_core::parse_tools_file(
        r#"
            [[tool]]
            name = "app_customer_set_name"
            description = "Update a customer name"
            sql = "UPDATE app_customers SET name = :name WHERE id = :id"
            output_mode = "rows"

            [[tool.params]]
            name = "id"
            type = "integer"
            required = true
            description = "Customer id"

            [[tool.params]]
            name = "name"
            type = "string"
            required = true
            description = "Customer name"
            "#,
    )
    .expect("custom tool parses");
    let loaded = oraclemcp_core::load_tools(
        &defs,
        &Classifier::engine_free_baseline(ClassifierConfig::new()),
        OperatingLevel::ReadWrite,
    )
    .expect("write custom tool loads on writable profile ceiling");
    assert_eq!(loaded[0].required_level, OperatingLevel::ReadWrite);

    let state = std::sync::Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools(
        Box::new(ExecRecordingMock {
            state: std::sync::Arc::clone(&state),
            rows_affected: 7,
        }),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
        std::sync::Arc::new(|_cx, _profile| {
            Box::pin(async move { Ok(session_bundle(OneRowMock)) })
        }),
        CustomToolCatalog::new(loaded),
        None,
    );

    let set_preview = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({
                "level": "READ_WRITE",
                "ttl_seconds": 900
            }),
        )
        .expect("session level preview to enable writable execution");
    let set_token = set_preview
        .pointer("/confirmation/confirm")
        .and_then(Value::as_str)
        .expect("session level preview minted execute confirmation");
    let elevated = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({
                "level": "READ_WRITE",
                "ttl_seconds": 900,
                "execute": true,
                "token": set_token,
            }),
        )
        .expect("writable session level should apply");
    assert_eq!(elevated["session"]["current_level"], json!("READ_WRITE"));

    let token = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({
                "sql": "UPDATE app_customers SET name = :name WHERE id = :id",
                "commit": true,
                "binds": ["Acme", 7],
            }),
        )
        .expect("custom tool SQL should preview");
    let token = token
        .pointer("/execute_confirmation/confirm")
        .and_then(Value::as_str)
        .expect("preview minted execute grant")
        .to_owned();

    let preview_queries = state.queried.lock().expect("queried mutex").clone();
    assert!(
        !preview_queries.is_empty(),
        "rows preview observes the catalog"
    );
    assert!(
        preview_queries
            .iter()
            .all(|sql| CatalogQueryId::ALL.iter().any(|id| sql == id.spec().sql)),
        "preview queries only the closed catalog"
    );
    assert!(state.executed.lock().expect("executed mutex").is_empty());

    let err = dispatcher
        .dispatch(
            "app_customer_set_name",
            json!({
                "id": 7,
                "name": "Acme",
                "commit": true,
            }),
        )
        .expect_err("custom tool should require execute confirmation for commit");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);

    let swapped_bind = dispatcher
        .dispatch(
            "app_customer_set_name",
            json!({
                "id": 7,
                "name": "Other",
                "commit": true,
                "confirm": token,
            }),
        )
        .expect_err("generic SQL preview must bind the custom tool's typed values");
    assert_eq!(swapped_bind.error_class, ErrorClass::RepreviewRequired);
    assert!(state.executed.lock().expect("executed mutex").is_empty());

    let out = dispatcher
        .dispatch(
            "app_customer_set_name",
            json!({
                "id": 7,
                "name": "Acme",
                "commit": true,
                "confirm": token,
            }),
        )
        .expect("custom tool applies with confirmation");
    assert_eq!(out["executed"], json!(true));
    assert_eq!(out["committed"], json!(true));
    assert_eq!(out["rolled_back"], json!(false));
    assert_eq!(out["rows_affected"], json!(7));

    let executed = state.executed.lock().expect("executed mutex");
    assert_eq!(executed.len(), 1);
    assert!(
        executed[0]
            .0
            .ends_with("UPDATE app_customers SET name = :name WHERE id = :id"),
        "execution used the tool body SQL in the audited statement"
    );
    assert_eq!(
        executed[0].1,
        vec![OracleBind::String("Acme".to_owned()), OracleBind::I64(7)]
    );
    let queries = state.queried.lock().expect("queried mutex");
    assert_eq!(
        &queries[..preview_queries.len()],
        preview_queries.as_slice()
    );
    let added_reads = &queries[preview_queries.len()..];
    let counts = added_reads
        .iter()
        .filter(|sql| sql.contains("tool=impact_probe") && sql.contains("SELECT COUNT(*)"))
        .collect::<Vec<_>>();
    assert!(
        counts.is_empty(),
        "named-bind DML has no supported positional count shape"
    );
    assert!(
        added_reads
            .iter()
            .any(|sql| sql == CatalogQueryId::MutationTarget.spec().sql),
        "the shared mutation proof still refreshes on this unsupported count shape"
    );
    assert!(
        added_reads.iter().all(
            |sql| CatalogQueryId::ALL.iter().any(|id| sql == id.spec().sql)
                || counts.contains(&sql)
        ),
        "only closed catalog reads and the exact generated count are admitted"
    );
    assert_eq!(
        &added_reads[added_reads.len() - 5..],
        &[
            CatalogQueryId::SessionContext.spec().sql.to_owned(),
            CatalogQueryId::ExecutionIdentity.spec().sql.to_owned(),
            CatalogQueryId::PdbIdentity.spec().sql.to_owned(),
            CatalogQueryId::ClosureMemberObject.spec().sql.to_owned(),
            CatalogQueryId::ClosureTriggers.spec().sql.to_owned(),
        ],
        "the final fact checkpoint still runs immediately before the one candidate execution"
    );
}

/// Load exactly one custom tool from inline TOML at a given profile ceiling — a
/// focused, database-free fixture for unit-testing the moved `custom_tool`
/// argument-extraction helpers (C6 de-monolith).
fn load_single_custom_tool(toml: &str, ceiling: OperatingLevel) -> oraclemcp_core::LoadedTool {
    let defs = oraclemcp_core::parse_tools_file(toml).expect("custom tool parses");
    let mut loaded = oraclemcp_core::load_tools(
        &defs,
        &Classifier::engine_free_baseline(ClassifierConfig::new()),
        ceiling,
    )
    .expect("custom tool loads");
    assert_eq!(loaded.len(), 1, "fixture defines exactly one tool");
    loaded.remove(0)
}

/// C6 coverage: `custom_tool_execute_args` (moved to `dispatch/custom_tool.rs`)
/// consumes every control key, then orders the remaining binds by the body's
/// placeholder order and JSON-encodes each `OracleBind` kind through
/// `bind_to_json`. One call exercises the success path of all four
/// `consume_custom_tool_control_*` helpers, `ordered_custom_tool_binds`, and the
/// String / F64 / Bool / Null / I64 arms of `bind_to_json` (the `TimestampTz`
/// arm is unreachable from a custom tool — no timestamp param type exists).
#[test]
fn custom_tool_execute_args_extracts_all_controls_and_orders_every_bind_kind() {
    let tool = load_single_custom_tool(
        r#"
            [[tool]]
            name = "app_multi_bind"
            description = "exercise every custom-tool bind conversion"
            sql = "UPDATE app_rows SET name = :name, score = :score, active = :active, note = :note WHERE id = :id"
            output_mode = "rows"

            [[tool.params]]
            name = "id"
            type = "integer"
            required = true

            [[tool.params]]
            name = "name"
            type = "string"
            required = true

            [[tool.params]]
            name = "score"
            type = "number"
            required = true

            [[tool.params]]
            name = "active"
            type = "boolean"
            required = true

            [[tool.params]]
            name = "note"
            type = "string"
            required = false
        "#,
        OperatingLevel::ReadWrite,
    );

    let args = json!({
        "id": 7,
        "name": "Acme",
        "score": 3.5,
        "active": true,
        "note": null,
        "commit": true,
        "hold": false,
        "capture_dbms_output": true,
        "max_dbms_output_lines": 10,
        "max_dbms_output_chars": 100,
        "timeout_seconds": 5,
        "confirm": "grant-token",
    });

    let execute = custom_tool_execute_args("app_multi_bind", &tool, &args)
        .expect("well-formed custom-tool args extract");

    assert_eq!(
        execute.sql,
        "UPDATE app_rows SET name = :name, score = :score, active = :active, note = :note WHERE id = :id"
    );
    assert!(execute.commit);
    assert!(!execute.hold);
    assert_eq!(execute.confirm.as_deref(), Some("grant-token"));
    assert!(execute.capture_dbms_output);
    assert_eq!(execute.dbms_output_max_lines, Some(10));
    assert_eq!(execute.dbms_output_max_chars, Some(100));
    assert_eq!(execute.timeout_seconds, Some(5));
    // Binds are ordered by the body's placeholder order (:name, :score, :active,
    // :note, :id), and each OracleBind kind is JSON-encoded by `bind_to_json`.
    assert_eq!(
        execute.binds,
        vec![
            json!("Acme"), // String
            json!(3.5),    // F64
            json!(true),   // Bool
            Value::Null,   // Null (optional param supplied as null)
            json!(7),      // I64
        ]
    );
}

/// C6 coverage: every rejection branch of the moved control-key consumers. Each
/// case trips a different helper — a non-object payload, a non-bool control, a
/// bool alias collision, a non-integer u64/usize control, a non-string confirm,
/// and a confirm/alias collision — so the error arms of `custom_tool_execute_args`
/// and the four `consume_custom_tool_control_*` helpers are all exercised.
#[test]
fn custom_tool_execute_args_rejects_malformed_control_arguments() {
    let tool = load_single_custom_tool(
        r#"
            [[tool]]
            name = "app_simple"
            description = "one integer bind"
            sql = "SELECT :id AS v FROM dual"
            output_mode = "rows"

            [[tool.params]]
            name = "id"
            type = "integer"
            required = true
        "#,
        OperatingLevel::ReadOnly,
    );

    let cases: &[(Value, &str)] = &[
        (json!("not-an-object"), "expected an object"),
        (
            json!({ "id": 1, "commit": "yes" }),
            "commit must be true/false",
        ),
        (
            json!({ "id": 1, "capture_dbms_output": true, "dbms_output": false }),
            "mutually exclusive",
        ),
        (
            json!({ "id": 1, "timeout_seconds": "soon" }),
            "must be a non-negative integer",
        ),
        (
            json!({ "id": 1, "max_dbms_output_lines": "lots" }),
            "must be a non-negative integer",
        ),
        (json!({ "id": 1, "confirm": 123 }), "must be a string"),
        (
            json!({ "id": 1, "confirm": "a", "token": "b" }),
            "mutually exclusive",
        ),
    ];
    for (args, needle) in cases {
        let err = match custom_tool_execute_args("app_simple", &tool, args) {
            Err(err) => err,
            Ok(_) => panic!("expected a refusal for {args}"),
        };
        assert_eq!(err.error_class, ErrorClass::InvalidArguments);
        assert!(
            err.message.contains(needle),
            "message {:?} should contain {:?}",
            err.message,
            needle,
        );
    }
}

#[test]
fn qa45_profile_switch_refreshes_every_discovery_surface_and_execution() {
    fn catalog(name: &str) -> CustomToolCatalog {
        let source = format!(
            r#"
                [[tool]]
                name = "{name}"
                description = "Profile-scoped {name}"
                sql = "SELECT :id AS value FROM dual"
                output_mode = "rows"

                [[tool.params]]
                name = "id"
                type = "integer"
                required = true
            "#,
        );
        let defs = oraclemcp_core::parse_tools_file(&source).expect("custom tool parses");
        CustomToolCatalog::new(
            oraclemcp_core::load_tools(
                &defs,
                &Classifier::engine_free_baseline(ClassifierConfig::new()),
                OperatingLevel::ReadOnly,
            )
            .expect("custom tool loads"),
        )
    }

    let catalog_a = catalog("custom_a");
    let loader: Arc<CustomToolLoader> = Arc::new(move |profile, _level| match profile.profile() {
        "profile_b" => Ok(catalog("custom_b")),
        "broken" => Err(ErrorEnvelope::new(
            ErrorClass::AtCapacity,
            "injected catalog-load refusal",
        )),
        other => panic!("unexpected profile {other}"),
    });
    let notifications = Arc::new(oraclemcp_core::NotificationHub::new());
    let dispatcher = Arc::new(OracleDispatcher::new_switchable_with_custom_tools(
        Box::new(OneRowMock),
        Some("profile_a".to_owned()),
        default_read_only_level(),
        Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        catalog_a.clone(),
        Some(loader),
    ));
    let registry = crate::registry::tool_registry();
    let capabilities = oraclemcp_core::CapabilitiesReport::new(
        "test",
        registry.tools.clone(),
        OperatingLevel::ReadOnly,
        oraclemcp_core::FeatureTiers {
            live_db: true,
            engine: false,
            http_transport: false,
        },
    );
    let server =
        oraclemcp_core::OracleMcpServer::new("test", registry, capabilities, dispatcher.clone())
            .with_notifications(Arc::clone(&notifications));

    run_with_current_cx(|_| {
        let before = server
            .handle_jsonrpc_request(
                json!({"jsonrpc":"2.0", "id":1, "method":"tools/list"}),
                None,
            )
            .expect("tools/list response");
        let before_names: Vec<&str> = before["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert!(before_names.contains(&"custom_a"));
        assert!(!before_names.contains(&"custom_b"));

        let switch = server
            .handle_jsonrpc_request(
                json!({
                    "jsonrpc":"2.0",
                    "id":10,
                    "method":"tools/call",
                    "params":{
                        "name":"oracle_switch_profile",
                        "arguments":{"profile":"profile_b"}
                    }
                }),
                None,
            )
            .expect("profile switch response");
        assert_eq!(
            switch["result"]["structuredContent"]["custom_catalog_generation"],
            json!(2)
        );
        let changed = server
            .drain_server_notifications(oraclemcp_core::notifications::STDIO_NOTIFICATION_OWNER);
        assert_eq!(changed.len(), 1);
        assert_eq!(
            changed[0]["method"],
            json!("notifications/tools/list_changed")
        );

        let after = server
            .handle_jsonrpc_request(
                json!({"jsonrpc":"2.0", "id":2, "method":"tools/list"}),
                None,
            )
            .expect("tools/list response");
        let after_names: Vec<&str> = after["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert!(!after_names.contains(&"custom_a"));
        assert!(after_names.contains(&"custom_b"));

        let capabilities = server
            .handle_jsonrpc_request(
                json!({
                    "jsonrpc":"2.0",
                    "id":3,
                    "method":"tools/call",
                    "params":{"name":"oracle_capabilities", "arguments":{}}
                }),
                None,
            )
            .expect("capabilities response");
        let capabilities = &capabilities["result"]["structuredContent"];
        let capability_names: Vec<&str> = capabilities["tools"]
            .as_array()
            .expect("capabilities tools")
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert!(!capability_names.contains(&"custom_a"));
        assert!(capability_names.contains(&"custom_b"));

        let resource = server
            .handle_jsonrpc_request(
                json!({
                    "jsonrpc":"2.0",
                    "id":4,
                    "method":"resources/read",
                    "params":{"uri":"oracle://tools"}
                }),
                None,
            )
            .expect("tools resource response");
        let resource: Value = serde_json::from_str(
            resource["result"]["contents"][0]["text"]
                .as_str()
                .expect("resource text"),
        )
        .expect("tools resource JSON");
        let resource_names: Vec<&str> = resource["tools"]
            .as_array()
            .expect("resource tools")
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert_eq!(resource_names, after_names);

        dispatcher
            .dispatch("custom_b", json!({"id":7}))
            .expect("newly advertised custom tool executes");
        let stale = dispatcher
            .dispatch("custom_a", json!({}))
            .expect_err("removed custom tool refuses");
        assert_eq!(stale.error_class, ErrorClass::InvalidArguments);

        let failed = server
            .handle_jsonrpc_request(
                json!({
                    "jsonrpc":"2.0",
                    "id":11,
                    "method":"tools/call",
                    "params":{
                        "name":"oracle_switch_profile",
                        "arguments":{"profile":"broken"}
                    }
                }),
                None,
            )
            .expect("catalog refusal response");
        assert_eq!(
            failed["result"]["structuredContent"]["error_class"],
            json!("AT_CAPACITY")
        );
        assert!(
            server
                .drain_server_notifications(
                    oraclemcp_core::notifications::STDIO_NOTIFICATION_OWNER,
                )
                .is_empty()
        );
        let after_failed = server
            .handle_jsonrpc_request(
                json!({"jsonrpc":"2.0", "id":5, "method":"tools/list"}),
                None,
            )
            .expect("tools/list after failed switch");
        let after_failed_names: Vec<&str> = after_failed["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|tool| tool["name"].as_str())
            .collect();
        assert_eq!(after_failed_names, after_names);
        dispatcher
            .dispatch("custom_b", json!({"id":7}))
            .expect("failed switch preserves executable catalog");
    });
}

#[test]
fn qa99_level_changes_and_ttl_expiry_emit_list_changed_only_when_visibility_changes() {
    let dispatcher = Arc::new(OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
    ));
    let registry = crate::registry::tool_registry();
    let capabilities = oraclemcp_core::CapabilitiesReport::new(
        "test",
        registry.tools.clone(),
        OperatingLevel::ReadOnly,
        oraclemcp_core::FeatureTiers {
            live_db: true,
            engine: false,
            http_transport: false,
        },
    );
    let server = oraclemcp_core::OracleMcpServer::new("test", registry, capabilities, dispatcher);
    let owner = oraclemcp_core::notifications::STDIO_NOTIFICATION_OWNER;
    let call = |id: u64, name: &str, arguments: Value| {
        server
            .handle_jsonrpc_request(
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": arguments }
                }),
                None,
            )
            .expect("tool response")
    };
    let listed_names = |id: u64| {
        server
            .handle_jsonrpc_request(
                json!({"jsonrpc":"2.0", "id":id, "method":"tools/list"}),
                None,
            )
            .expect("tools/list response")["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|tool| tool["name"].as_str().map(str::to_owned))
            .collect::<Vec<_>>()
    };

    let read_only = listed_names(1);
    assert!(read_only.iter().any(|name| name == "oracle_execute"));
    assert!(read_only.iter().any(|name| name == "execute_approved"));
    assert!(server.drain_server_notifications(owner).is_empty());

    let preview = call(
        2,
        "oracle_set_session_level",
        json!({"level":"READ_WRITE", "ttl_seconds":60}),
    );
    let confirm = preview["result"]["structuredContent"]["confirmation"]["confirm"]
        .as_str()
        .expect("preview confirmation")
        .to_owned();
    assert!(
        server.drain_server_notifications(owner).is_empty(),
        "preview does not change the served catalog"
    );
    call(
        3,
        "oracle_set_session_level",
        json!({
            "level":"READ_WRITE",
            "ttl_seconds":60,
            "execute":true,
            "confirm":confirm
        }),
    );
    let elevated = server.drain_server_notifications(owner);
    assert_eq!(elevated.len(), 1);
    assert_eq!(
        elevated[0]["method"],
        json!("notifications/tools/list_changed")
    );
    assert!(listed_names(4).iter().any(|name| name == "oracle_execute"));

    call(5, "oracle_set_session_level", json!({"action":"status"}));
    assert!(
        server.drain_server_notifications(owner).is_empty(),
        "status at an unchanged level is silent"
    );
    call(6, "oracle_set_session_level", json!({"action":"drop"}));
    assert_eq!(server.drain_server_notifications(owner).len(), 1);
    assert!(listed_names(7).iter().any(|name| name == "oracle_execute"));

    let preview = call(
        8,
        "oracle_set_session_level",
        json!({"level":"READ_WRITE", "ttl_seconds":1}),
    );
    let confirm = preview["result"]["structuredContent"]["confirmation"]["confirm"]
        .as_str()
        .expect("second preview confirmation")
        .to_owned();
    call(
        9,
        "oracle_set_session_level",
        json!({
            "level":"READ_WRITE",
            "ttl_seconds":1,
            "execute":true,
            "confirm":confirm
        }),
    );
    assert_eq!(server.drain_server_notifications(owner).len(), 1);
    std::thread::sleep(std::time::Duration::from_millis(1_100));
    server
        .handle_jsonrpc_request(json!({"jsonrpc":"2.0", "id":10, "method":"ping"}), None)
        .expect("ping response after expiry");
    assert_eq!(
        server.drain_server_notifications(owner).len(),
        1,
        "the first request after monotonic TTL expiry reports catalog shrinkage"
    );
    assert!(listed_names(11).iter().any(|name| name == "oracle_execute"));
}

#[test]
fn malformed_args_are_invalid_arguments_not_a_panic() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    // Missing required `table`.
    let err = dispatcher
        .dispatch("oracle_describe", json!({ "owner": "HR" }))
        .expect_err("missing required arg errors");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);

    let err = dispatcher
        .dispatch("oracle_plscope_inspect", json!({ "owner": "HR" }))
        .expect_err("missing PL/Scope object name errors");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert!(err.message.contains("missing required `name`"));
}

#[test]
fn null_args_behave_like_empty_object_args() {
    for name in tool_names() {
        let d_empty = OracleDispatcher::new_switchable(
            Box::new(OneRowMock),
            Some("dev".to_owned()),
            ddl_level(),
            Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        );
        let d_null = OracleDispatcher::new_switchable(
            Box::new(OneRowMock),
            Some("dev".to_owned()),
            ddl_level(),
            Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        );
        let empty = d_empty.dispatch(name, json!({}));
        let null = d_null.dispatch(name, Value::Null);
        match (&empty, &null) {
            (Ok(_), Ok(_)) => {}
            (Err(e1), Err(e2)) => assert_eq!(
                e1.error_class, e2.error_class,
                "{name}: omitted-args (null) classified differently from empty object"
            ),
            _ => panic!("{name}: null args and empty-object args disagree (one Ok, one Err)"),
        }
    }
}

#[test]
fn db_error_maps_to_a_classified_envelope() {
    let dispatcher = OracleDispatcher::new(Box::new(FailingMock));
    let err = dispatcher
        .dispatch("oracle_schema_inspect", json!({ "owner": "HR" }))
        .expect_err("ORA-00942 propagates as an envelope");
    assert_eq!(err.error_class, ErrorClass::ObjectNotFound);
    assert_eq!(err.ora_code, Some(942));
}

#[test]
fn oversized_first_query_row_propagates_without_cursor_or_result_entry() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let args = json!({
        "sql": "SELECT object_name, lob_value FROM user_objects",
        "max_result_bytes": 1,
    });

    for attempt in 1..=2 {
        let error = dispatcher
            .dispatch("oracle_query", args.clone())
            .expect_err("an oversized first row must remain a typed dispatch error");
        assert_eq!(error.error_class, ErrorClass::InvalidArguments);
        assert!(error.message.contains("row at offset 0"));
        assert!(error.message.contains("row-payload cap"));

        let wire_error = error.to_json();
        assert!(
            wire_error.get("next_cursor").is_none()
                && wire_error.get("rows").is_none()
                && wire_error.get("result").is_none(),
            "attempt {attempt} emitted a resumable/result entry for a refused row: {wire_error}"
        );
        assert!(
            wire_error.to_string().len() < 1_024,
            "dispatch error must stay bounded independently of row contents"
        );
    }
}

#[test]
fn query_export_is_minted_for_the_dispatch_principal_and_exact_scopes() {
    let exports = Arc::new(oraclemcp_core::ExportRegistry::new());
    let dispatcher =
        OracleDispatcher::new_with_profile(Box::new(OneRowMock), Some("dev".to_owned()))
            .with_exports(Arc::clone(&exports));
    let read = scope_grant("oracle:read");
    let principal_a = "oauth:principal-a";
    let output = dispatcher
        .dispatch_with_context(
            "oracle_query",
            json!({
                "sql": "SELECT object_name FROM user_objects",
                "export": true,
                "export_format": "csv",
            }),
            DispatchContext::with_scope_grant(&read).with_principal_key(principal_a),
        )
        .expect("principal A materializes an export");
    let uri = output["export"]["uri"].as_str().expect("export URI");
    let id = uri
        .strip_prefix("oracle-export://")
        .expect("export URI scheme");

    let owner = oraclemcp_core::ExportAccess::new(
        Some("different-advisory-profile"),
        principal_a,
        Some(&read.0),
    );
    assert!(
        exports.read(id, &owner).is_ok(),
        "same principal and scopes can resume independently of profile"
    );
    let cross_principal =
        oraclemcp_core::ExportAccess::new(Some("dev"), "oauth:principal-b", Some(&read.0));
    let error = exports
        .read(id, &cross_principal)
        .expect_err("same scopes do not transfer export ownership");
    assert_eq!(error.error_class, ErrorClass::ObjectNotFound);
    let public = format!("{uri}{}", error.to_json());
    assert!(!public.contains(principal_a));
    assert!(!public.contains("principal-b"));
}

#[test]
fn query_binds_are_accepted_and_typed() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let out = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT * FROM t WHERE id = :1 AND active = :2", "binds": [42, true] }),
        )
        .expect("binds accepted");
    assert!(out["columns"].is_array() || out.is_object());
}

#[test]
fn arrow_query_decodes_to_the_same_governed_rows_as_json_mode() {
    let json_mode = OracleDispatcher::new(Box::new(OneRowMock))
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT owner, object_name FROM all_objects" }),
        )
        .expect("JSON query dispatches");
    let arrow_mode = OracleDispatcher::new(Box::new(OneRowMock))
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT owner, object_name FROM all_objects",
                "format": "arrow"
            }),
        )
        .expect("Arrow query dispatches");

    assert_eq!(arrow_mode["format"], json!("arrow"));
    assert!(
        arrow_mode.get("rows").is_none(),
        "Arrow mode never leaves a parallel unmasked JSON row channel"
    );
    assert_eq!(arrow_mode["columns"], json_mode["columns"]);
    assert_eq!(
        Value::Array(decode_arrow_json_rows(&arrow_mode)),
        json_mode["rows"],
        "Arrow IPC is lossless relative to the default JSON response"
    );
}

#[test]
fn arrow_query_refuses_export_or_streaming_delivery_modes() {
    for incompatible in [json!({ "export": true }), json!({ "streaming": true })] {
        let mut args = serde_json::Map::new();
        args.insert(
            "sql".to_owned(),
            Value::String("SELECT owner FROM all_objects".to_owned()),
        );
        args.insert("format".to_owned(), Value::String("arrow".to_owned()));
        args.extend(incompatible.as_object().expect("object").clone());
        let err = OracleDispatcher::new(Box::new(OneRowMock))
            .dispatch("oracle_query", Value::Object(args))
            .expect_err("Arrow only supports a governed inline result page");
        assert_eq!(err.error_class, ErrorClass::InvalidArguments);
        assert!(err.message.contains("format=arrow"), "{err:?}");
    }
}

#[test]
fn query_bind_values_do_not_echo_to_protocol_output() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let out = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT * FROM t WHERE payload = :1 AND id = :2",
                "binds": ["n-s6-bind-secret-not-in-rendered-surfaces", 42424242],
            }),
        )
        .expect("binds accepted");
    let serialized = out.to_string();
    for forbidden in ["n-s6-bind-secret-not-in-rendered-surfaces", "42424242"] {
        assert!(
            !serialized.contains(forbidden),
            "{forbidden} leaked in query output: {out}"
        );
    }
}

#[test]
fn query_accepts_page_and_width_compatibility_args() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let out = dispatcher
        .dispatch(
            "query",
            json!({
                "sql": "SELECT object_name, lob_value FROM user_objects",
                "limit": 25,
                "max_col_width": 3,
                "max_lob_chars": 4,
                "max_result_bytes": 4096,
                "deep_decode": true,
                "max_structured_rows": 2000,
                "max_structured_cells": 20000,
                "max_structured_bytes": 2097152,
                "max_structured_depth": 12,
                "numbers_as_float": false
            }),
        )
        .expect("query args accepted");
    assert_eq!(out["row_count"], json!(1));
    assert_eq!(out["rows"][0]["OBJECT_NAME"]["value"], json!("EMP"));
    assert_eq!(out["rows"][0]["OBJECT_NAME"]["truncated"], json!(true));
    assert_eq!(out["rows"][0]["LOB_VALUE"]["value"], json!("larg"));
    assert_eq!(out["rows"][0]["LOB_VALUE"]["truncated"], json!(true));
}

#[test]
fn query_structured_decode_caps_require_deep_decode_for_larger_limits() {
    let safe_args: QueryArgs = serde_json::from_value(json!({
        "sql": "SELECT json_col FROM t",
        "max_structured_rows": StructuredDecodeCaps::DEEP.max_rows,
        "max_structured_cells": StructuredDecodeCaps::DEEP.max_cells,
        "max_structured_bytes": StructuredDecodeCaps::DEEP.max_bytes,
        "max_structured_depth": StructuredDecodeCaps::DEEP.max_depth
    }))
    .expect("query args parse");
    assert_eq!(
        query_serialize_options_from_args(&safe_args).structured_decode_caps,
        StructuredDecodeCaps::default(),
        "larger structured caps require deep_decode=true"
    );

    let deep_args: QueryArgs = serde_json::from_value(json!({
        "sql": "SELECT json_col FROM t",
        "deep_decode": true
    }))
    .expect("query args parse");
    assert_eq!(
        query_serialize_options_from_args(&deep_args).structured_decode_caps,
        StructuredDecodeCaps::deep()
    );

    let lowered_args: QueryArgs = serde_json::from_value(json!({
        "sql": "SELECT json_col FROM t",
        "deep_decode": true,
        "max_structured_rows": 2,
        "max_structured_cells": 3,
        "max_structured_bytes": 128,
        "max_structured_depth": 4
    }))
    .expect("query args parse");
    assert_eq!(
        query_serialize_options_from_args(&lowered_args).structured_decode_caps,
        StructuredDecodeCaps::new(2, 3, 128, 4)
    );
}

#[test]
fn profile_result_masking_policy_flows_into_query_serialization_fail_closed() {
    let cfg = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "prod"
        connect_string = "prod:1521/svc"

        [profiles.masking]
        mask_unknown_default = true

        [[profiles.masking.rules]]
        column_match = { column = "EMAIL" }
        action = "mask"
        tag = "pii.email"
        "#,
    )
    .expect("valid masking config");
    let policy = result_masking_policy_from_profile(cfg.profile("prod").expect("profile"))
        .expect("runtime masking policy loads")
        .expect("runtime masking policy");
    let args: QueryArgs = serde_json::from_value(json!({
        "sql": "SELECT email, ssn FROM customers"
    }))
    .expect("query args parse");
    let opts = query_serialize_options_from_args_with_policy(&args, Some(&policy));
    let row = OracleRow {
        columns: vec![
            (
                "EMAIL".to_owned(),
                OracleCell::new("VARCHAR2", Some("alice@example.com".to_owned())),
            ),
            (
                "SSN".to_owned(),
                OracleCell::new("VARCHAR2", Some("123-45-6789".to_owned())),
            ),
        ],
    };

    let out = serialize_row(&row, &opts);
    assert_eq!(out["EMAIL"], json!(oraclemcp_db::MASKED_RESULT_VALUE));
    assert_eq!(
        out["SSN"],
        json!(oraclemcp_db::MASKED_RESULT_VALUE),
        "unlisted columns remain masked by default"
    );
    let rendered = out.to_string();
    assert!(!rendered.contains("alice@example.com"));
    assert!(!rendered.contains("123-45-6789"));
}

#[test]
fn invalid_bind_type_is_invalid_arguments() {
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let err = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT 1", "binds": [ {"nested": "object"} ] }),
        )
        .expect_err("object bind rejected");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
}

/// A connection that MUST never be touched: any query/execute panics. Proves
/// the read-only gate refuses a statement *before* it can reach Oracle.
struct NoExecMock;
#[async_trait::async_trait(?Send)]
impl OracleConnection for NoExecMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo::default())
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        _sql: &str,
        _b: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        panic!("a refused statement must never reach the database (query_rows)")
    }
    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        panic!("a refused statement must never reach the database (execute)")
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

/// A preview may observe only closed catalog SQL. Candidate reads and every
/// execute still panic, so level/token tests cannot hide statement execution.
struct CatalogOnlyNoExecMock;
#[async_trait::async_trait(?Send)]
impl OracleConnection for CatalogOnlyNoExecMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo::default())
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if sql == CatalogQueryId::GetSource.spec().sql
            && let Some(rows) =
                mock_plain_table_dictionary(CatalogQueryId::ClosureSource.spec().sql, binds)
        {
            return Ok(rows);
        }
        if let Some(rows) = mock_approval_count_rows(sql) {
            return Ok(rows);
        }
        if let Some(rows) = mock_complete_dependencies(sql, binds)
            .or_else(|| mock_plain_table_dictionary(sql, binds))
        {
            return Ok(rows);
        }
        assert!(
            CatalogQueryId::ALL.iter().any(|id| sql == id.spec().sql),
            "preview attempted non-catalog SQL: {sql}"
        );
        Err(DbError::Query(
            "ORA-00942: synthetic catalog unavailable".into(),
        ))
    }
    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        match _sql {
            "BEGIN SYS.DBMS_FLASHBACK.DISABLE; END;"
            | "BEGIN SYS.DBMS_FLASHBACK.ENABLE_AT_SYSTEM_CHANGE_NUMBER(:1); END;"
            | SET_TRANSACTION_READ_ONLY => Ok(0),
            _ => panic!("preview attempted candidate execution"),
        }
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        panic!("preview must never commit")
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

#[derive(Default)]
struct TouchCounts {
    ping: AtomicUsize,
    describe: AtomicUsize,
    query: AtomicUsize,
    execute: AtomicUsize,
    commit: AtomicUsize,
    rollback: AtomicUsize,
    close: AtomicUsize,
}

impl TouchCounts {
    fn total(&self) -> usize {
        self.ping.load(Ordering::SeqCst)
            + self.describe.load(Ordering::SeqCst)
            + self.query.load(Ordering::SeqCst)
            + self.execute.load(Ordering::SeqCst)
            + self.commit.load(Ordering::SeqCst)
            + self.rollback.load(Ordering::SeqCst)
            + self.close.load(Ordering::SeqCst)
    }
}

struct TouchCountingMock {
    counts: Arc<TouchCounts>,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for TouchCountingMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        self.counts.close.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        self.counts.ping.fetch_add(1, Ordering::SeqCst);
        panic!("guard-before-I/O test must not ping the database")
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        self.counts.describe.fetch_add(1, Ordering::SeqCst);
        panic!("guard-before-I/O test must not describe the database")
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        _sql: &str,
        _b: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        self.counts.query.fetch_add(1, Ordering::SeqCst);
        panic!("guard-before-I/O test must not query the database")
    }

    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        self.counts.execute.fetch_add(1, Ordering::SeqCst);
        panic!("guard-before-I/O test must not execute against the database")
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        self.counts.commit.fetch_add(1, Ordering::SeqCst);
        panic!("guard-before-I/O test must not commit")
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        self.counts.rollback.fetch_add(1, Ordering::SeqCst);
        panic!("guard-before-I/O test must not roll back")
    }
}

struct LifecycleCleanupMock {
    rollbacks: Arc<AtomicUsize>,
    executes: Arc<AtomicUsize>,
    closes: Arc<AtomicUsize>,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for LifecycleCleanupMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            backend: Some(OracleBackend::RustOracle),
            connection_strategy: Some("single_session".to_owned()),
            pool_open_connections: None,
            server_version: None,
            database_role: None,
            open_mode: None,
            db_unique_name: None,
            service_name: None,
            instance_name: None,
            read_only: false,
            read_only_reason: None,
            current_schema: Some("APP".to_owned()),
            current_edition: None,
            session_user: Some("APP".to_owned()),
            current_user: Some("APP".to_owned()),
            proxy_user: None,
            sid: None,
            serial_number: None,
            module: None,
            action: None,
            client_identifier: None,
            client_info: None,
            os_user: None,
            host: None,
            machine: None,
            terminal: None,
            program: None,
            client_driver: None,
            server_features: None,
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        Ok(mock_approval_count_rows(sql)
            .or_else(|| mock_plain_table_dictionary(sql, binds))
            .unwrap_or_default())
    }

    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        self.executes.fetch_add(1, Ordering::SeqCst);
        panic!("stale lifecycle grant must fail before database execute")
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        panic!("stale lifecycle grant must fail before commit")
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        self.rollbacks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        self.closes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn close_dispatcher_for_test(
    dispatcher: &OracleDispatcher,
    reason: DispatchCloseReason,
) -> Result<(), ErrorEnvelope> {
    RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds")
        .block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            ToolDispatch::close(dispatcher, &cx, reason).await
        })
}

#[test]
fn lifecycle_close_rolls_back_and_revokes_execution_grants() {
    use oraclemcp_audit::{AuditError, AuditRecord, AuditSink, MemoryAuditSink, SigningKey};

    struct SharedSink(Arc<MemoryAuditSink>);
    impl AuditSink for SharedSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
        }

        fn append_with_verdict_certificate(
            &self,
            record: &AuditRecord,
            certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
        ) -> Result<(), AuditError> {
            self.0.append_with_verdict_certificate(record, certificate)
        }

        fn flush(&self) -> Result<(), AuditError> {
            self.0.flush()
        }
    }

    let rollbacks = Arc::new(AtomicUsize::new(0));
    let executes = Arc::new(AtomicUsize::new(0));
    let closes = Arc::new(AtomicUsize::new(0));
    let sink = Arc::new(MemoryAuditSink::new());
    let auditor = Arc::new(oraclemcp_audit::Auditor::new(
        Box::new(SharedSink(sink.clone())),
        SigningKey::new("test-key", b"lifecycle-close-test-key-12345678".to_vec())
            .expect("valid test key"),
    ));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(LifecycleCleanupMock {
            rollbacks: Arc::clone(&rollbacks),
            executes: Arc::clone(&executes),
            closes: Arc::clone(&closes),
        }),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_auditor(auditor);
    let sql = "UPDATE employees SET salary = salary WHERE employee_id = 1";
    let confirm = preview_confirm(&dispatcher, sql);

    let before_close_rollbacks = rollbacks.load(Ordering::SeqCst);
    close_dispatcher_for_test(&dispatcher, DispatchCloseReason::SessionDelete)
        .expect("lifecycle cleanup succeeds");

    assert_eq!(rollbacks.load(Ordering::SeqCst), before_close_rollbacks + 1);
    assert_eq!(closes.load(Ordering::SeqCst), 1);
    let all_records = sink.records();
    assert_eq!(
        all_records
            .iter()
            .filter(|record| record.tool == "impact_probe")
            .count(),
        2
    );
    let records = all_records
        .into_iter()
        .filter(|record| record.tool != "impact_probe")
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.tool, "lane_lifecycle");
    assert_eq!(record.sql_preview, "<sql text redacted; see sql_sha256>");
    assert_eq!(
        record.sql_sha256,
        oraclemcp_audit::sha256_hex(b"LANE_CLOSE")
    );
    assert_eq!(
        record.cancel.as_ref().map(|c| c.kind.as_str()),
        Some("User")
    );
    assert_eq!(
        record.cancel.as_ref().map(|c| c.reason.as_str()),
        Some("session_delete")
    );
    assert!(record.hash_is_valid());
    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirm": confirm }),
        )
        .expect_err("old grant must be rejected after lifecycle close");
    assert_eq!(err.error_class, ErrorClass::RuntimeStateRequired);
    assert!(
        err.message
            .contains("no longer owns an active profile generation"),
        "a closed lane must fail before it can evaluate a stale grant: {}",
        err.message
    );
    assert_eq!(
        executes.load(Ordering::SeqCst),
        0,
        "revoked grant must fail before database execute"
    );
}

#[test]
fn dispatch_reload_and_close_race_releases_only_the_bound_generation() {
    let before = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "prod"
        connect_string = "old:1521/svc"
        "#,
    )
    .expect("before config");
    let after = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "prod"
        connect_string = "new:1521/svc"
        "#,
    )
    .expect("after config");
    let plan = ConfigReloadPlan::between(&before, &after);
    let drain = ProfileDrainState::from_config(before.clone());
    let dispatcher = Arc::new(
        OracleDispatcher::new_with_profile_level(
            Box::new(OneRowMock),
            Some("prod".to_owned()),
            default_read_only_level(),
        )
        .with_profile_drain_state(drain.clone()),
    );
    let start = Arc::new(Barrier::new(4));

    let query_dispatcher = Arc::clone(&dispatcher);
    let query_start = Arc::clone(&start);
    let (query_tx, query_rx) = std_mpsc::channel();
    let query = std::thread::spawn(move || {
        query_start.wait();
        query_tx
            .send(query_dispatcher.dispatch(
                "oracle_query",
                json!({ "sql": "SELECT 1 AS label FROM dual" }),
            ))
            .expect("send query result");
    });

    let reload_state = drain.clone();
    let reload_start = Arc::clone(&start);
    let (reload_tx, reload_rx) = std_mpsc::channel();
    let reload_before = before.clone();
    let reload_after = after.clone();
    let reload = std::thread::spawn(move || {
        reload_start.wait();
        reload_tx
            .send(reload_state.apply_config_reload_plan(&plan, &reload_before, &reload_after))
            .expect("send reload result");
    });

    let close_dispatcher = Arc::clone(&dispatcher);
    let close_start = Arc::clone(&start);
    let (close_tx, close_rx) = std_mpsc::channel();
    let close = std::thread::spawn(move || {
        close_start.wait();
        close_tx
            .send(close_dispatcher_for_test(
                close_dispatcher.as_ref(),
                DispatchCloseReason::SessionDelete,
            ))
            .expect("send close result");
    });

    start.wait();
    let query_result = query_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("query completes without lock inversion");
    if let Err(error) = query_result {
        assert_eq!(error.error_class, ErrorClass::RuntimeStateRequired);
    }
    reload_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("reload completes without lock inversion")
        .expect("reload applies");
    close_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("close completes without lock inversion")
        .expect("close succeeds");
    query.join().expect("query thread");
    reload.join().expect("reload thread");
    close.join().expect("close thread");

    let post_close = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT 1 AS label FROM dual" }),
        )
        .expect_err("closed old lane cannot dispatch on the replacement generation");
    assert_eq!(post_close.error_class, ErrorClass::RuntimeStateRequired);
    assert!(drain.draining_profiles().is_empty());
    assert_eq!(
        drain
            .accepted_config()
            .expect("replacement accepted")
            .profile("prod")
            .and_then(|profile| profile.connect_string.as_deref()),
        Some("new:1521/svc")
    );
}

#[test]
fn lifecycle_timeout_close_audits_timeout_reason() {
    use oraclemcp_audit::{AuditError, AuditRecord, AuditSink, MemoryAuditSink, SigningKey};

    struct SharedSink(Arc<MemoryAuditSink>);
    impl AuditSink for SharedSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
        }

        fn append_with_verdict_certificate(
            &self,
            record: &AuditRecord,
            certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
        ) -> Result<(), AuditError> {
            self.0.append_with_verdict_certificate(record, certificate)
        }

        fn flush(&self) -> Result<(), AuditError> {
            self.0.flush()
        }
    }

    let rollbacks = Arc::new(AtomicUsize::new(0));
    let executes = Arc::new(AtomicUsize::new(0));
    let closes = Arc::new(AtomicUsize::new(0));
    let sink = Arc::new(MemoryAuditSink::new());
    let auditor = Arc::new(oraclemcp_audit::Auditor::new(
        Box::new(SharedSink(sink.clone())),
        SigningKey::new("test-key", b"lifecycle-timeout-test-key-12345".to_vec())
            .expect("valid test key"),
    ));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(LifecycleCleanupMock {
            rollbacks: Arc::clone(&rollbacks),
            executes,
            closes: Arc::clone(&closes),
        }),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_auditor(auditor);

    close_dispatcher_for_test(&dispatcher, DispatchCloseReason::Timeout)
        .expect("timeout lifecycle cleanup succeeds");

    assert_eq!(rollbacks.load(Ordering::SeqCst), 1);
    assert_eq!(closes.load(Ordering::SeqCst), 1);
    let records = sink.records();
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.tool, "lane_lifecycle");
    assert_eq!(record.sql_preview, "<sql text redacted; see sql_sha256>");
    assert_eq!(
        record.sql_sha256,
        oraclemcp_audit::sha256_hex(b"LANE_CLOSE")
    );
    assert_eq!(
        record.cancel.as_ref().map(|c| c.kind.as_str()),
        Some("Timeout")
    );
    assert_eq!(
        record.cancel.as_ref().map(|c| c.reason.as_str()),
        Some("idle_timeout")
    );
    assert!(record.hash_is_valid());
}

#[test]
fn finalization_timeout_audits_unknown_before_best_effort_cleanup() {
    use oraclemcp_audit::{
        AuditError, AuditOutcome, AuditRecord, AuditSink, Auditor, MemoryAuditSink, SigningKey,
    };

    struct SharedSink(Arc<MemoryAuditSink>);
    impl AuditSink for SharedSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
        }

        fn append_with_verdict_certificate(
            &self,
            record: &AuditRecord,
            certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
        ) -> Result<(), AuditError> {
            self.0.append_with_verdict_certificate(record, certificate)
        }

        fn flush(&self) -> Result<(), AuditError> {
            self.0.flush()
        }
    }

    struct FinalizationTimeoutMock {
        sink: Arc<MemoryAuditSink>,
        rollbacks: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for FinalizationTimeoutMock {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }

        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            panic!("a known-unknown finalization timeout must audit without awaiting DB evidence")
        }

        async fn query_rows(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            Ok(Vec::new())
        }

        async fn execute(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            Ok(0)
        }

        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            let records = self.sink.records();
            assert_eq!(
                records.len(),
                1,
                "durable terminal lifecycle audit must precede best-effort rollback"
            );
            assert_eq!(records[0].outcome, AuditOutcome::UnknownDiscarded);
            self.rollbacks.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let sink = Arc::new(MemoryAuditSink::new());
    let rollbacks = Arc::new(AtomicUsize::new(0));
    let auditor = Arc::new(Auditor::new(
        Box::new(SharedSink(Arc::clone(&sink))),
        SigningKey::new(
            "test-key",
            b"request-finalization-timeout-test-key".to_vec(),
        )
        .expect("valid test key"),
    ));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(FinalizationTimeoutMock {
            sink: Arc::clone(&sink),
            rollbacks: Arc::clone(&rollbacks),
        }),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_auditor(auditor);

    close_dispatcher_for_test(&dispatcher, DispatchCloseReason::RequestFinalizationTimeout)
        .expect("known-unknown lifecycle record survives best-effort cleanup");

    assert_eq!(rollbacks.load(Ordering::SeqCst), 1);
    let records = sink.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].tool, "lane_lifecycle");
    assert_eq!(records[0].outcome, AuditOutcome::UnknownDiscarded);
    assert_eq!(
        records[0]
            .cancel
            .as_ref()
            .map(|cancel| cancel.reason.as_str()),
        Some("request_finalization_timeout")
    );
    assert!(records[0].hash_is_valid());
    assert_eq!(
        dispatcher
            .connection_quarantine()
            .expect("quarantine lock")
            .expect("finalization timeout quarantines")
            .outcome,
        AuditOutcome::UnknownDiscarded
    );
}

#[test]
fn partial_request_limit_install_failure_quarantines_failed_rollback() {
    #[derive(Default)]
    struct LimitState {
        call_timeout: Mutex<Option<Duration>>,
        request_deadline: Mutex<Option<Time>>,
        deadline_restore_attempts: AtomicUsize,
        timeout_restore_attempts: AtomicUsize,
    }

    struct LimitInstallFailureMock {
        state: Arc<LimitState>,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for LimitInstallFailureMock {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }

        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo::default())
        }

        async fn query_rows(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            Ok(Vec::new())
        }

        async fn execute(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            Ok(0)
        }

        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        fn call_timeout(&self) -> Result<Option<Duration>, DbError> {
            Ok(*self.state.call_timeout.lock().expect("call timeout mutex"))
        }

        fn set_call_timeout(&self, timeout: Option<Duration>) -> Result<(), DbError> {
            if timeout.is_none()
                && self
                    .state
                    .call_timeout
                    .lock()
                    .expect("call timeout mutex")
                    .is_some()
            {
                self.state
                    .timeout_restore_attempts
                    .fetch_add(1, Ordering::SeqCst);
                return Err(DbError::Internal(
                    "injected call-timeout rollback failure".to_owned(),
                ));
            }
            *self.state.call_timeout.lock().expect("call timeout mutex") = timeout;
            Ok(())
        }

        fn request_deadline(&self, _cx: &Cx) -> Result<Option<Time>, DbError> {
            Ok(*self
                .state
                .request_deadline
                .lock()
                .expect("request deadline mutex"))
        }

        fn set_request_deadline(&self, _cx: &Cx, deadline: Option<Time>) -> Result<(), DbError> {
            if deadline.is_none()
                && self
                    .state
                    .request_deadline
                    .lock()
                    .expect("request deadline mutex")
                    .is_some()
            {
                self.state
                    .deadline_restore_attempts
                    .fetch_add(1, Ordering::SeqCst);
                return Err(DbError::Internal(
                    "injected request-deadline rollback failure".to_owned(),
                ));
            }
            *self
                .state
                .request_deadline
                .lock()
                .expect("request deadline mutex") = deadline;
            Ok(())
        }

        fn set_request_quota(
            &self,
            _cx: &Cx,
            quota: Option<DbRequestQuota>,
        ) -> Result<(), DbError> {
            if quota.is_some() {
                return Err(DbError::Internal(
                    "injected request-quota installation failure".to_owned(),
                ));
            }
            Ok(())
        }
    }

    let state = Arc::new(LimitState::default());
    let conn = LimitInstallFailureMock {
        state: Arc::clone(&state),
    };
    let quarantine = SyncMutex::new(None);
    RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds")
        .block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            let deadline = cx.now() + Duration::from_secs(30);
            let quota = DbRequestQuota::new(asupersync::Budget::new().with_poll_quota(10));
            let error = match ConnectionLimitGuard::install(
                &cx,
                &conn,
                Some(&quarantine),
                Some(Duration::from_secs(5)),
                Some(deadline),
                Some(quota),
            ) {
                Ok(_) => panic!("request-quota installation should fail"),
                Err(error) => error,
            };
            assert!(error.to_string().contains("limit rollback also failed"));
        });

    assert_eq!(state.deadline_restore_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(state.timeout_restore_attempts.load(Ordering::SeqCst), 1);
    let quarantine = quarantine
        .lock()
        .expect("quarantine mutex")
        .clone()
        .expect("failed limit rollback quarantines");
    assert_eq!(
        quarantine.outcome,
        oraclemcp_audit::AuditOutcome::UnknownDiscarded
    );
    assert!(
        quarantine
            .message
            .contains("prior limits could not be restored"),
        "{}",
        quarantine.message
    );
}

#[test]
fn writes_ddl_and_dcl_are_refused_before_touching_the_db() {
    let dispatcher = OracleDispatcher::new(Box::new(NoExecMock));
    // Each must be refused fail-closed — and NoExecMock panics if any of
    // them reaches the connection, so a pass here also proves non-execution.
    for sql in [
        "INSERT INTO hr.employees (id) VALUES (1)",
        "UPDATE hr.employees SET salary = 0",
        "DELETE FROM hr.employees",
        "DROP TABLE hr.employees",
        "TRUNCATE TABLE hr.employees",
        "CREATE OR REPLACE PROCEDURE p AS BEGIN NULL; END;",
        "GRANT DBA TO scott",
        "ALTER SYSTEM FLUSH SHARED_POOL",
    ] {
        let err = dispatcher
            .dispatch("oracle_query", json!({ "sql": sql }))
            .expect_err(&format!("expected a fail-closed refusal for: {sql}"));
        assert!(
            matches!(
                err.error_class,
                ErrorClass::OperatingLevelTooLow | ErrorClass::ForbiddenStatement
            ),
            "{sql} -> unexpected class {:?}",
            err.error_class
        );
    }
}

#[test]
fn edition_lifecycle_executes_a_legal_linear_child_and_retires_it_through_ddl_gates() {
    let state = Arc::new(EditionLifecycleState::default());
    let dispatcher = edition_lifecycle_dispatcher(Arc::clone(&state));
    let create = "CREATE EDITION legal_child AS CHILD OF legal_parent";

    let created = execute_confirmed_edition_sql(&dispatcher, create)
        .expect("the sole child of an edition is a governed DDL operation");
    assert_eq!(created["executed"], json!(true));
    assert_eq!(created["committed"], json!(true));
    assert_eq!(created["required_level"], json!("DDL"));
    assert_eq!(created["danger"], json!("DESTRUCTIVE"));
    let queries = state.queries.lock().expect("edition query mutex");
    // Preview, early destination, consume and wire each read the physical identity.
    assert_edition_reads(&queries, 4, 8);
    let child_queries = queries
        .iter()
        .filter(|(sql, _)| sql.to_ascii_lowercase().contains("from sys.all_editions"))
        .collect::<Vec<_>>();
    assert_eq!(child_queries.len(), 1);
    assert!(
        child_queries[0]
            .0
            .to_ascii_lowercase()
            .contains("from sys.all_editions")
    );
    assert_eq!(
        child_queries[0].1,
        vec![OracleBind::String("LEGAL_PARENT".to_owned())],
        "the parent is a positional bind, never SQL interpolation"
    );
    drop(queries);

    let retired = execute_confirmed_edition_sql(&dispatcher, "DROP EDITION legal_parent CASCADE")
        .expect("retiring an old edition uses the same DDL confirmation path");
    assert_eq!(retired["executed"], json!(true));
    assert_eq!(retired["required_level"], json!("DDL"));
    let executed = state.executed.lock().expect("edition execute mutex");
    assert_eq!(executed.len(), 2);
    assert!(executed[0].ends_with(create));
    assert!(executed[1].ends_with("DROP EDITION legal_parent CASCADE"));
    drop(executed);
    assert_eq!(state.commits.load(Ordering::SeqCst), 2);
}

#[test]
fn edition_second_child_is_refused_before_oracle_with_a_typed_one_child_envelope() {
    let state = Arc::new(EditionLifecycleState::default());
    state.child_already_exists.store(true, Ordering::SeqCst);
    let dispatcher = edition_lifecycle_dispatcher(Arc::clone(&state));
    let create = "CREATE EDITION rejected_child AS CHILD OF occupied_parent";

    let error = execute_confirmed_edition_sql(&dispatcher, create)
        .expect_err("a parent that already has a child must never issue a second CREATE");
    assert_eq!(error.error_class, ErrorClass::ForbiddenStatement);
    assert_eq!(error.ora_code, Some(38_807));
    let reason = error
        .structured_reason
        .as_ref()
        .expect("one-child refusal must be machine-readable");
    assert_eq!(reason.category, ReasonCategory::OneChildEdition);
    assert_eq!(
        reason.offending_construct.as_deref(),
        Some("CREATE EDITION … AS CHILD OF …")
    );
    assert!(
        reason
            .minimal_rewrite
            .as_deref()
            .is_some_and(|step| step.contains("retire or merge"))
    );
    assert!(
        error
            .next_steps
            .iter()
            .any(|step| step.contains("ORA-38807")),
        "the remediation must honestly name Oracle's one-child rule: {error:?}"
    );
    assert_edition_reads(&state.queries.lock().unwrap(), 2, 4);
    assert!(
        state
            .executed
            .lock()
            .expect("edition execute mutex")
            .is_empty(),
        "the conflict must be refused before CREATE EDITION reaches Oracle"
    );
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

#[test]
fn two_independent_services_reconcile_same_parent_create_against_oracle() {
    let state = Arc::new(EditionLifecycleState::default());
    *state
        .create_preflight_barrier
        .lock()
        .expect("edition race barrier mutex") = Some(Arc::new(Barrier::new(2)));
    let first_dispatcher = edition_lifecycle_dispatcher(Arc::clone(&state));
    let second_dispatcher = edition_lifecycle_dispatcher(Arc::clone(&state));
    let start = Arc::new(Barrier::new(3));
    let first_start = Arc::clone(&start);
    let first = std::thread::spawn(move || {
        first_start.wait();
        execute_confirmed_edition_sql(
            &first_dispatcher,
            "CREATE EDITION first_child AS CHILD OF shared_parent",
        )
    });
    let second_start = Arc::clone(&start);
    let second = std::thread::spawn(move || {
        second_start.wait();
        execute_confirmed_edition_sql(
            &second_dispatcher,
            "CREATE EDITION second_child AS CHILD OF shared_parent",
        )
    });
    start.wait();
    let first = first.join().expect("first service thread");
    let second = second.join().expect("second service thread");
    assert!(
        first.is_ok() ^ second.is_ok(),
        "one service wins: {first:?} / {second:?}"
    );
    let loser = first
        .err()
        .or(second.err())
        .expect("one service loses at Oracle");
    assert_eq!(
        loser.error_class,
        ErrorClass::ConnectionFailed,
        "DDL's uncertain terminal boundary quarantines the losing session: {loser:?}"
    );
    assert!(
        loser.message.contains("ORA-38807"),
        "the authoritative Oracle rejection is preserved in the terminal diagnostic: {loser:?}"
    );
    assert_eq!(
        state.executed.lock().expect("edition execute mutex").len(),
        2,
        "both independent services reach CREATE; Oracle, not a mocked preflight, resolves the race"
    );
}

#[test]
fn edition_service_owned_reservation_refuses_a_second_session_before_dictionary_oracle_io() {
    let create = "CREATE EDITION competing_child AS CHILD OF inflight_parent";
    let parent = match parse_edition_lifecycle_sql(create) {
        EditionLifecycleParse::Parsed(EditionLifecycleSql::CreateChild { parent, .. }) => parent,
        other => panic!("test fixture must be an exact edition create: {other:?}"),
    };
    let pdb_scope = oraclemcp_db::PdbIdentityScope::ServiceStateStore {
        identity: oraclemcp_db::PdbIdentity {
            dbid: "424242".to_owned(),
            con_uid: "9001".to_owned(),
        },
    };
    let state = Arc::new(EditionLifecycleState::default());
    // Stateful HTTP creates a dispatcher for each session. Both sessions must
    // receive the one board owned by their serving process; otherwise each
    // session could pass the advisory preflight and race only at Oracle.
    let service_reservations = Arc::new(SyncMutex::new(HashSet::new()));
    let first_session = edition_lifecycle_dispatcher(Arc::clone(&state))
        .with_edition_creation_reservations(Arc::clone(&service_reservations));
    let second_session = edition_lifecycle_dispatcher(Arc::clone(&state))
        .with_edition_creation_reservations(Arc::clone(&service_reservations));
    let _first_proposal = reserve_edition_child_slot(
        &parent,
        &pdb_scope,
        Some("d2-edition-test"),
        &first_session.edition_creation_reservations,
    )
    .expect("first proposal reserves the parent's only child slot");

    let error = execute_confirmed_edition_sql(&second_session, create)
        .expect_err("an in-flight proposal in another served session owns the only child slot");
    assert_eq!(
        error
            .structured_reason
            .as_ref()
            .map(|reason| reason.category),
        Some(ReasonCategory::OneChildEdition)
    );
    let queries = state.queries.lock().expect("edition query mutex");
    assert_edition_reads(&queries, 2, 3);
    assert!(
        queries
            .iter()
            .all(|(sql, _)| !sql.to_ascii_lowercase().contains("from sys.all_editions")),
        "the local reservation resolves the concurrent conflict before the edition dictionary preflight"
    );
    assert!(
        state
            .executed
            .lock()
            .expect("edition execute mutex")
            .is_empty(),
        "the second CREATE must never reach Oracle"
    );
}

#[test]
fn edition_scoped_source_paths_refuse_table_changes_with_a_typed_explanation_before_db_io() {
    let state = Arc::new(EditionLifecycleState::default());
    let dispatcher = edition_lifecycle_dispatcher(Arc::clone(&state));

    for (tool, args) in [
        (
            "oracle_create_or_replace",
            json!({ "source_code": "CREATE TABLE stage_table (id NUMBER)" }),
        ),
        (
            "oracle_patch_source",
            json!({
                "name": "stage_table",
                "object_type": "TABLE",
                "old_text": "old",
                "new_text": "new",
            }),
        ),
        (
            "oracle_compile_object",
            json!({ "name": "stage_table", "object_type": "TABLE" }),
        ),
    ] {
        let error = dispatcher
            .dispatch(tool, args)
            .expect_err("edition-scoped table change must be refused before Oracle");
        assert_eq!(error.error_class, ErrorClass::ForbiddenStatement, "{tool}");
        let reason = error
            .structured_reason
            .as_ref()
            .expect("edition refusal must be machine-readable");
        assert_eq!(reason.category, ReasonCategory::NotEditionable, "{tool}");
        let wire = serde_json::to_value(&error).expect("serialize typed edition refusal");
        assert_eq!(
            wire["structured_reason"]["category"],
            json!("NOT_EDITIONABLE"),
            "{tool} must expose a stable wire category"
        );
        assert_eq!(
            reason.offending_construct.as_deref(),
            Some("non-editionable object type TABLE"),
            "{tool}"
        );
        assert!(
            reason
                .minimal_rewrite
                .as_deref()
                .is_some_and(|rewrite| rewrite.contains("table and data changes")),
            "{tool} must explain that table/data work is outside the stage"
        );
        assert!(
            error.message.contains("never tables or data"),
            "{tool} must state the isolation limit"
        );
    }

    assert!(
        state
            .queries
            .lock()
            .expect("edition query mutex")
            .is_empty(),
        "a non-editionable source request must not query Oracle"
    );
    assert!(
        state
            .executed
            .lock()
            .expect("edition execute mutex")
            .is_empty(),
        "a non-editionable source request must not execute Oracle DDL"
    );
}

#[test]
fn malformed_and_unauthorized_sql_are_refused_before_any_db_io() {
    let counts = Arc::new(TouchCounts::default());
    let dispatcher = OracleDispatcher::new(Box::new(TouchCountingMock {
        counts: counts.clone(),
    }));

    for sql in [
        "SELECT * FROM",
        "DELETE FROM important_table",
        "SELECT 1 FROM dual; GRANT DBA TO scott",
    ] {
        let err = match dispatcher.dispatch("oracle_query", json!({ "sql": sql })) {
            Ok(value) => panic!("expected fail-closed refusal for {sql}, got {value}"),
            Err(err) => err,
        };
        assert!(
            matches!(
                err.error_class,
                ErrorClass::SyntaxError
                    | ErrorClass::ForbiddenStatement
                    | ErrorClass::OperatingLevelTooLow
            ),
            "{sql} -> unexpected class {:?}",
            err.error_class
        );
    }

    assert_eq!(
        counts.total(),
        0,
        "malformed or unauthorized SQL must be classified before any DB I/O or transaction state"
    );
}

#[test]
fn sequence_nextval_is_refused_by_oracle_query_before_any_db_io() {
    let counts = Arc::new(TouchCounts::default());
    let dispatcher = OracleDispatcher::new(Box::new(TouchCountingMock {
        counts: Arc::clone(&counts),
    }));

    for sql in [
        "SELECT app_seq.NEXTVAL FROM dual",
        "SELECT app.app_seq.nextval FROM dual",
        "SELECT \"App\".\"App Seq\".NEXTVAL FROM dual",
        "SELECT (app_seq . NEXTVAL) AS generated_id FROM dual",
        "SELECT app_seq /* split */ . /* split */ NEXTVAL FROM dual",
        "SELECT app.app_seq.NEXTVAL@prod.example FROM dual",
    ] {
        let err = dispatcher
            .dispatch("oracle_query", json!({ "sql": sql }))
            .expect_err("NEXTVAL must not enter the read-only query path");
        assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow, "{sql:?}");
    }

    assert_eq!(
        counts.total(),
        0,
        "sequence mutation must be rejected by the guard before any database I/O"
    );
}

#[test]
fn sequence_nextval_dml_execution_warns_that_rollback_cannot_restore_it() {
    let state = Arc::new(ExecState::default());
    let intents = write_intent_log("sequence-nextval");
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(IntentObservingExecMock {
            state: Arc::clone(&state),
            intents: Arc::clone(&intents),
        }),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_write_intent_log(Arc::clone(&intents));
    let sql = "INSERT INTO orders (id) VALUES (app_seq.NEXTVAL)";

    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({ "sql": sql }))
        .expect("NEXTVAL has a governed READ_WRITE preview path");
    assert_eq!(preview["allowed_on_read_only"], json!(false));
    assert_eq!(preview["required_level"], json!("READ_WRITE"));
    assert!(
        preview["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("independently of transaction rollback")),
        "preview must disclose that sequence advancement is permanent"
    );
    let confirm = preview
        .pointer("/execute_confirmation/confirm")
        .and_then(Value::as_str)
        .expect("preview minted a confirmation")
        .to_owned();
    assert_eq!(preview["execute_confirmation"]["commit"], json!(false));
    assert_eq!(
        preview["next_actions"][0]["intent"],
        json!("execute_non_transactional_effect")
    );
    assert_eq!(
        preview["next_actions"][0]["args"]["confirm"],
        json!(confirm.clone())
    );

    let out = dispatcher
        .dispatch("oracle_execute", json!({ "sql": sql, "confirm": confirm }))
        .expect("confirmed NEXTVAL executes only on the governed path");
    assert_eq!(out["committed"], json!(false));
    assert_eq!(out["rolled_back"], json!(true));
    assert!(
        out["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("independently of transaction rollback"))
    );
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
    assert!(
        intents.unresolved().expect("intent snapshot").is_empty(),
        "the confirmed permanent effect must resolve its durable intent after execution"
    );

    let replay = dispatcher
        .dispatch("oracle_execute", json!({ "sql": sql, "confirm": confirm }))
        .expect_err("the confirmation for a permanent effect must be single-use");
    assert_eq!(replay.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
}

#[test]
fn sequence_nextval_rollback_default_requires_confirmation_before_database_io() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    );

    for sql in [
        "INSERT INTO orders (id) VALUES (app_seq.NEXTVAL)",
        "UPDATE orders SET id = app_seq.NEXTVAL WHERE id = 1",
    ] {
        let err = dispatcher
            .dispatch("oracle_execute", json!({ "sql": sql }))
            .expect_err("rollback cannot undo NEXTVAL, so omission of confirm must fail closed");
        assert_eq!(err.error_class, ErrorClass::ChallengeRequired, "{sql:?}");
    }
    let wrapped = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "BEGIN x := app_seq.NEXTVAL; END;" }),
        )
        .expect_err("engine-free caller PL/SQL must use direct static DML instead");
    assert_eq!(wrapped.error_class, ErrorClass::ForbiddenStatement);
    assert!(state.executed.lock().expect("exec mutex").is_empty());
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

#[test]
fn sequence_nextval_rollback_default_rejects_wrong_confirmation_before_database_io() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let wrong_confirm = preview_confirm(
        &dispatcher,
        "UPDATE employees SET name = name WHERE employee_id = 100",
    );

    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": "INSERT INTO orders (id) VALUES (app_seq.NEXTVAL)",
                "confirm": wrong_confirm,
            }),
        )
        .expect_err("a confirmation for different SQL must not authorize NEXTVAL");
    assert_eq!(err.error_class, ErrorClass::RepreviewRequired);
    assert!(state.executed.lock().expect("exec mutex").is_empty());
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

#[test]
fn sequence_nextval_query_is_never_offered_to_execute_without_fetching() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let sql = "SELECT app_seq.NEXTVAL FROM dual";
    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({ "sql": sql }))
        .expect("query-shaped NEXTVAL can be explained safely");

    assert_eq!(preview["required_level"], json!("READ_WRITE"));
    assert_eq!(preview["execute_confirmation"], Value::Null);
    assert_eq!(preview["next_actions"][0]["intent"], json!("rewrite_sql"));
    assert!(
        preview["next_actions"][0]["message"]
            .as_str()
            .is_some_and(|message| message.contains("does not fetch query rows"))
    );

    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "confirm": "must-not-be-consumed" }),
        )
        .expect_err("execute-with-rowcount cannot prove a SELECT NEXTVAL was fetched");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert!(state.executed.lock().expect("exec mutex").is_empty());
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

#[test]
fn sequence_nextval_ddl_batch_preview_keeps_aggregate_class_but_offers_no_execution() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("dev".to_owned()),
        ddl_level(),
    );
    let preview = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({
                "sql": "SELECT app_seq.NEXTVAL FROM dual; DROP TABLE audit_log"
            }),
        )
        .expect("DDL-capable profile can preview the aggregate batch");

    assert_eq!(preview["danger"], json!("DESTRUCTIVE"));
    assert_eq!(preview["required_level"], json!("DDL"));
    assert!(
        preview["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("Destructive/DDL"))
    );
    assert_eq!(preview["execute_confirmation"], Value::Null);
    assert_eq!(preview["next_actions"][0]["intent"], json!("rewrite_sql"));
}

#[test]
fn read_only_select_passes_the_gate() {
    // A plain SELECT (no unproven function call) is proven read-only and runs.
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let out = dispatcher
            .dispatch(
                "oracle_query",
                json!({ "sql": "SELECT object_name FROM all_objects WHERE owner = :1", "binds": ["HR"] }),
            )
            .expect("a read-only SELECT must pass the gate");
    assert!(out.is_object());
}

// =======================================================================
// K9 — flashback / AS-OF read mode (STRUCTURED `as_of`)
//
// Safety contract: the base SELECT is proven read-only by the UNCHANGED
// classifier FIRST; only then is the proven query bounded in a DBMS_FLASHBACK
// window. `as_of` never enters the classifier input or the SQL text.
// =======================================================================

#[test]
fn as_of_never_enters_the_classifier_input_so_the_base_decision_is_byte_identical() {
    // `as_of` deserializes into its OWN field; it never touches `sql`. So the
    // exact text the dispatcher marks + classifies is the SAME base SELECT with
    // or without `as_of`, and therefore so is the GuardDecision (byte-identical).
    let base = "SELECT count(*) AS c FROM app.t WHERE id = :1";
    let args_without: QueryArgs = serde_json::from_value(json!({ "sql": base })).expect("args");
    let args_with: QueryArgs =
        serde_json::from_value(json!({ "sql": base, "as_of": { "scn": 42 } })).expect("args");
    assert!(args_without.as_of.is_none());
    assert!(args_with.as_of.is_some(), "as_of parses into its own field");
    assert_eq!(
        args_without.sql, args_with.sql,
        "the SELECT text is untouched by as_of"
    );

    let marked_without = with_audit_marker(&args_without.sql, None, "oracle_query");
    let marked_with = with_audit_marker(&args_with.sql, None, "oracle_query");
    assert_eq!(
        marked_without, marked_with,
        "the classifier input is identical with and without as_of"
    );
    let decision_without: GuardDecision = READ_PRECHECK_CLASSIFIER.classify(&marked_without);
    let decision_with: GuardDecision = READ_PRECHECK_CLASSIFIER.classify(&marked_with);
    assert_eq!(
        decision_without, decision_with,
        "the base SELECT classifies to a byte-identical GuardDecision"
    );
    assert_eq!(
        decision_without.required_level,
        Some(OperatingLevel::ReadOnly),
        "the text-only precheck preserves the base read decision"
    );
}

#[test]
fn non_read_base_is_refused_before_any_flashback_or_db_io() {
    // NoExecMock panics on any query/execute — so reaching the assertions proves
    // the refusal happened BEFORE any DBMS_FLASHBACK ENABLE or DB round trip.
    // The refusal is DERIVED from the GuardDecision on the classified text; a
    // byte-identical refusal with and without `as_of` proves the classifier saw
    // the SAME base SELECT (the flashback target is applied AFTER, never fused
    // into the classified SQL).
    let dispatcher = OracleDispatcher::new(Box::new(NoExecMock));
    for base in [
        "UPDATE app.t SET x = 1",
        "SELECT * FROM app.t FOR UPDATE",
        "DELETE FROM app.t",
    ] {
        let without = dispatcher
            .dispatch("oracle_query", json!({ "sql": base }))
            .expect_err("non-read base is refused");
        let with_as_of = dispatcher
            .dispatch(
                "oracle_query",
                json!({ "sql": base, "as_of": { "scn": 9_000_000 } }),
            )
            .expect_err("non-read base is refused even with a valid as_of");
        assert_eq!(
            without.error_class, with_as_of.error_class,
            "{base}: refusal class identical with/without as_of"
        );
        assert_eq!(
            without.message, with_as_of.message,
            "{base}: byte-identical refusal message with/without as_of"
        );
        assert!(
            matches!(
                without.error_class,
                ErrorClass::ForbiddenStatement | ErrorClass::OperatingLevelTooLow
            ),
            "{base} -> unexpected class {:?}",
            without.error_class
        );
    }
}

#[test]
fn as_of_with_both_scn_and_timestamp_is_rejected_before_db_io() {
    // NoExecMock never runs; a both-set / empty as_of is a structural refusal
    // returned before classification even completes.
    let dispatcher = OracleDispatcher::new(Box::new(NoExecMock));
    let both = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT 1 FROM dual",
                "as_of": { "scn": 100, "timestamp": "2026-07-08 10:00:00" }
            }),
        )
        .expect_err("both scn and timestamp set is invalid");
    assert_eq!(both.error_class, ErrorClass::InvalidArguments);

    let empty = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT 1 FROM dual", "as_of": {} }),
        )
        .expect_err("an empty as_of (neither scn nor timestamp) is invalid");
    assert_eq!(empty.error_class, ErrorClass::InvalidArguments);
}

#[test]
fn read_base_with_as_of_dispatches_through_the_flashback_wrapper() {
    // A proven read + as_of runs end-to-end through `read_query_as_of` against a
    // mock that accepts the DBMS_FLASHBACK enable/disable executes and returns
    // rows — the happy path is wired and returns a normal query response.
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let out = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT count(*) AS c FROM app.t", "as_of": { "scn": 9_000_000 } }),
        )
        .expect("a proven read with as_of runs inside the flashback window");
    assert!(out.is_object());
    assert!(
        out.get("rows").is_some(),
        "returns a normal, inline query response"
    );
    assert_eq!(
        out["observed_scn"],
        json!(9_000_000_u64),
        "the client receives the exact SCN used for the flashback read"
    );
}

#[test]
fn timestamp_as_of_echoes_oracles_resolved_scn_to_the_client() {
    // The timestamp stays out of the classifier input, but Oracle resolves it
    // to an exact SCN before the flashback window opens. The driver-free mock
    // returns 424242 for TIMESTAMP_TO_SCN, so this asserts the client sees the
    // resolved replay handle rather than the caller's lossy timestamp string.
    let dispatcher = OracleDispatcher::new(Box::new(OneRowMock));
    let out = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT count(*) AS c FROM app.t",
                "as_of": { "timestamp": "2026-07-13 12:00:00" }
            }),
        )
        .expect("a timestamp flashback read resolves and returns its SCN");
    assert_eq!(out["observed_scn"], json!(424_242_u64));
}

#[test]
fn as_of_flashback_definition_error_surfaces_typed_tool_envelope() {
    let dispatcher = OracleDispatcher::new(Box::new(FlashbackFailingMock {
        message: "ORA-01466: unable to read data - table definition has changed",
    }));
    let err = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT count(*) AS c FROM app.t", "as_of": { "scn": 9_000_000 } }),
        )
        .expect_err("post-DDL flashback read is a typed refusal");

    assert_eq!(err.error_class, ErrorClass::FlashbackDefinitionChanged);
    assert_eq!(err.ora_code, Some(1466));
    assert!(
        err.next_steps
            .iter()
            .any(|step| step.contains("DDL boundary")),
        "{:?}",
        err.next_steps
    );
}

#[test]
fn oracle_diff_flashback_retention_error_surfaces_typed_tool_envelope() {
    let dispatcher = OracleDispatcher::new(Box::new(FlashbackFailingMock {
        message: "ORA-08180: no snapshot found based on specified time",
    }));
    let err = dispatcher
        .dispatch(
            "oracle_diff",
            json!({
                "sql": "SELECT id FROM app.t",
                "scn_a": 1,
                "scn_b": 2,
                "key": ["ID"]
            }),
        )
        .expect_err("oracle_diff maps flashback page failures to typed refusals");

    assert_eq!(err.error_class, ErrorClass::FlashbackRetentionExceeded);
    assert_eq!(err.ora_code, Some(8180));
    assert!(
        err.next_steps.iter().any(|step| {
            step == "retry with a SCN/timestamp inside the database's readable flashback range"
        }),
        "{:?}",
        err.next_steps
    );
}

#[test]
fn preview_sql_reports_read_only_gate_decision_without_running_sql() {
    let dispatcher = OracleDispatcher::new(Box::new(NoExecMock));
    let select = dispatcher
        .dispatch("oracle_preview_sql", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect("preview select");
    assert_eq!(select["allowed_on_read_only"], json!(true));
    assert_eq!(select["gate_decision"], json!("allow"));
    assert_eq!(select["required_level"], json!("READ_ONLY"));
    assert_eq!(select["session_level"], json!("READ_ONLY"));
    assert_eq!(select["profile_ceiling"], json!("READ_ONLY"));
    assert_eq!(select["next_actions"][0]["tool"], json!("oracle_query"));
    assert_eq!(select["next_actions"][0]["intent"], json!("run_read"));

    let write = dispatcher
        .dispatch("preview_sql", json!({ "sql": "DELETE FROM t" }))
        .expect("preview write alias");
    assert_eq!(write["allowed_on_read_only"], json!(false));
    assert_ne!(write["gate_decision"], json!("allow"));
    assert_eq!(
        write["next_actions"][0]["tool"],
        json!("oracle_list_profiles")
    );
}

#[test]
fn preview_sql_uses_configured_profile_ceiling() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(CatalogOnlyNoExecMock),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::Ddl, false),
    );

    let write = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({ "sql": "DELETE FROM t WHERE id = 1" }),
        )
        .expect("preview write");
    assert_eq!(write["allowed_on_read_only"], json!(false));
    assert_eq!(write["gate_decision"], json!("require_step_up"));
    assert_eq!(write["step_up_target"], json!("READ_WRITE"));
    assert_eq!(write["profile_ceiling"], json!("DDL"));
    assert_eq!(write["protected"], json!(false));
    assert_eq!(
        write["next_actions"][0]["tool"],
        json!("oracle_set_session_level")
    );

    let ddl = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({ "sql": "CREATE TABLE t (id NUMBER)" }),
        )
        .expect("preview ddl");
    assert_eq!(ddl["gate_decision"], json!("require_step_up"));
    assert_eq!(ddl["step_up_target"], json!("DDL"));
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn create_or_replace_preview_is_default_and_does_not_execute() {
    assert_engine_free_compile_counterpart(&[(
        "oracle_create_or_replace",
        json!({"source_code": "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn create_or_replace_preview_is_default_and_does_not_execute() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let out = dispatcher
        .dispatch(
            "oracle_create_or_replace",
            json!({ "source_code": "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual" }),
        )
        .expect("create-or-replace preview");
    assert_eq!(out["preview"], json!(true));
    assert_eq!(out["applied"], json!(false));
    assert_eq!(out["required_level"], json!("DDL"));
    assert_eq!(out["gate_decision"], json!("allow"));
    assert_eq!(out["detected_object"]["owner"], json!("APP"));
    assert_eq!(out["detected_object"]["name"], json!("EMP_V"));
    assert_eq!(out["detected_object"]["object_type"], json!("VIEW"));
    assert_eq!(
        out["confirmation"]["tool"],
        json!("oracle_create_or_replace")
    );
    assert_eq!(
        out["next_actions"][0]["tool"],
        json!("oracle_create_or_replace")
    );
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn create_or_replace_plsql_procedure_floors_at_ddl_and_mints_own_grant() {
    assert_engine_free_compile_counterpart(&[(
        "oracle_create_or_replace",
        json!({"source_code": "CREATE OR REPLACE PROCEDURE p AS BEGIN NULL; END;"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn create_or_replace_plsql_procedure_floors_at_ddl_and_mints_own_grant() {
    // oracle-p0d6: a PL/SQL-bearing CREATE OR REPLACE PROCEDURE now floors at
    // DDL (was READ_WRITE), consistent with CREATE OR REPLACE VIEW and
    // oracle_patch_source. At a DDL-level session the preview therefore Allows,
    // mints its OWN single-use confirmation grant, and attributes the apply to
    // oracle_create_or_replace (no delegation to oracle_execute).
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        ddl_level(),
    );
    let source = "CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END;";
    let out = dispatcher
        .dispatch("oracle_create_or_replace", json!({ "source_code": source }))
        .expect("plsql create-or-replace preview");
    assert_eq!(out["preview"], json!(true));
    assert_eq!(
        out["required_level"],
        json!("DDL"),
        "PL/SQL CREATE OR REPLACE must require DDL, not READ_WRITE"
    );
    assert_eq!(out["gate_decision"], json!("allow"));
    assert_eq!(
        out["confirmation"]["tool"],
        json!("oracle_create_or_replace")
    );
    assert!(
        out["confirmation"]["confirm"].is_string(),
        "a DDL-level PL/SQL CoR must mint its own single-use grant (not confirmation=None): {out:#}"
    );
    assert_eq!(
        out["next_actions"][0]["tool"],
        json!("oracle_create_or_replace"),
        "the apply action must stay on oracle_create_or_replace, not delegate to oracle_execute"
    );

    // At READ_WRITE the same statement now requires a step-up to DDL (a DML
    // principal must NOT be able to replace stored code — definer-rights escalation).
    let rw = OracleDispatcher::new_with_profile_level(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::Ddl, false),
    );
    let preview = rw
        .dispatch("oracle_create_or_replace", json!({ "source_code": source }))
        .expect("preview inspectable below current level");
    assert_eq!(preview["gate_decision"], json!("require_step_up"));
    assert_eq!(preview["step_up_target"], json!("DDL"));
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn create_or_replace_package_spec_preview_is_ddl_and_mints_confirmation() {
    assert_engine_free_compile_counterpart(&[(
        "oracle_create_or_replace",
        json!({"source_code": "CREATE OR REPLACE PACKAGE emp_api AS PROCEDURE p; END emp_api;"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn create_or_replace_package_spec_preview_is_ddl_and_mints_confirmation() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        ddl_level(),
    );
    let source = "CREATE OR REPLACE PACKAGE emp_api AS PROCEDURE run(p_value NUMBER); END emp_api;";

    let preview = dispatcher
        .dispatch("oracle_create_or_replace", json!({ "source_code": source }))
        .expect("valid package specification previews");

    assert_eq!(preview["preview"], json!(true));
    assert_eq!(preview["applied"], json!(false));
    assert_eq!(preview["danger"], json!("DESTRUCTIVE"));
    assert_eq!(preview["required_level"], json!("DDL"));
    assert_eq!(preview["gate_decision"], json!("allow"));
    assert_eq!(preview["detected_object"]["owner"], json!("APP"));
    assert_eq!(preview["detected_object"]["name"], json!("EMP_API"));
    assert_eq!(preview["detected_object"]["object_type"], json!("PACKAGE"));
    assert_eq!(
        preview["confirmation"]["tool"],
        json!("oracle_create_or_replace")
    );
    assert!(preview["confirmation"]["confirm"].is_string());
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn create_or_replace_package_spec_apply_uses_preview_grant_once() {
    assert_engine_free_compile_counterpart(&[(
        "oracle_create_or_replace",
        json!({"source_code": "CREATE OR REPLACE PACKAGE emp_api AS PROCEDURE p; END emp_api;"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn create_or_replace_package_spec_apply_uses_preview_grant_once() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );
    let source = "CREATE OR REPLACE PACKAGE emp_api AS PROCEDURE run(p_value NUMBER); END emp_api;";
    let preview = dispatcher
        .dispatch("oracle_create_or_replace", json!({ "source_code": source }))
        .expect("valid package specification previews");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("package preview confirmation");
    let fact_snapshots_before = state
        .queried
        .lock()
        .unwrap()
        .iter()
        .filter(|sql| sql.as_str() == CatalogQueryId::PdbIdentity.spec().sql)
        .count();

    let applied = dispatcher
        .dispatch(
            "oracle_create_or_replace",
            json!({ "source_code": source, "execute": true, "confirm": confirm }),
        )
        .expect("confirmed package specification applies");

    assert_eq!(applied["applied"], json!(true));
    assert_eq!(applied["committed"], json!(true));
    assert_eq!(applied["detected_object"]["object_type"], json!("PACKAGE"));
    let fact_snapshots_after = state
        .queried
        .lock()
        .unwrap()
        .iter()
        .filter(|sql| sql.as_str() == CatalogQueryId::PdbIdentity.spec().sql)
        .count();
    assert_eq!(
        fact_snapshots_after - fact_snapshots_before,
        2,
        "apply observes fresh facts before consume and execute, without a redundant wrapper snapshot"
    );
    let executed = state.executed.lock().expect("exec mutex");
    assert_eq!(executed.len(), 1);
    assert!(executed[0].0.ends_with(source));
    drop(executed);

    let replay = dispatcher
        .dispatch(
            "oracle_create_or_replace",
            json!({ "source_code": source, "execute": true, "confirm": confirm }),
        )
        .expect_err("package preview grant is single-use");
    assert_eq!(replay.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn create_or_replace_stored_bodies_preview_and_apply_exactly_once() {
    assert_engine_free_compile_counterpart(&[
        (
            "oracle_create_or_replace",
            json!({"source_code": "CREATE OR REPLACE PACKAGE BODY emp_api AS PROCEDURE run IS BEGIN NULL; END run; END emp_api;"}),
        ),
        (
            "oracle_create_or_replace",
            json!({"source_code": "CREATE OR REPLACE TYPE BODY employee_t AS MEMBER FUNCTION label RETURN VARCHAR2 IS BEGIN RETURN 'ok'; END label; END employee_t;"}),
        ),
    ]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn create_or_replace_stored_bodies_preview_and_apply_exactly_once() {
    for (source, object_type) in [
        (
            "CREATE OR REPLACE PACKAGE BODY emp_api AS PROCEDURE run IS BEGIN NULL; END run; END emp_api;",
            "PACKAGE BODY",
        ),
        (
            "CREATE OR REPLACE TYPE BODY employee_t AS MEMBER FUNCTION label RETURN VARCHAR2 IS BEGIN RETURN 'ok'; END label; END employee_t;",
            "TYPE BODY",
        ),
    ] {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(state.clone())),
            Some("dev".to_owned()),
            ddl_level(),
        );

        let preview = dispatcher
            .dispatch("oracle_create_or_replace", json!({ "source_code": source }))
            .expect("valid stored body previews");
        assert_eq!(preview["preview"], json!(true), "{source}");
        assert_eq!(preview["applied"], json!(false), "{source}");
        assert_eq!(preview["danger"], json!("DESTRUCTIVE"), "{source}");
        assert_eq!(preview["required_level"], json!("DDL"), "{source}");
        assert_eq!(preview["gate_decision"], json!("allow"), "{source}");
        assert_eq!(
            preview["detected_object"]["object_type"],
            json!(object_type),
            "{source}"
        );
        let confirm = preview["confirmation"]["confirm"]
            .as_str()
            .expect("stored-body preview mints DDL confirmation");
        assert!(
            state.executed.lock().expect("exec mutex").is_empty(),
            "preview must not execute the stored body"
        );
        assert_eq!(state.commits.load(Ordering::SeqCst), 0);

        let applied = dispatcher
            .dispatch(
                "oracle_create_or_replace",
                json!({
                    "source_code": source,
                    "execute": true,
                    "confirm": confirm,
                    "include_errors": false,
                }),
            )
            .expect("confirmed stored body applies");
        assert_eq!(applied["applied"], json!(true), "{source}");
        assert_eq!(applied["committed"], json!(true), "{source}");
        let executed = state.executed.lock().expect("exec mutex");
        assert_eq!(
            executed.len(),
            1,
            "stored body executes exactly once: {source}"
        );
        assert!(executed[0].0.ends_with(source), "{source}");
        drop(executed);
        assert_eq!(state.commits.load(Ordering::SeqCst), 1, "{source}");
    }
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn create_or_replace_stored_call_specs_preview_and_apply_exactly_once() {
    assert_engine_free_compile_counterpart(&[
        (
            "oracle_create_or_replace",
            json!({"source_code": "CREATE OR REPLACE PACKAGE BODY emp_api AS PROCEDURE run AS LANGUAGE JAVA NAME 'EmployeeApi.run()'; END emp_api;"}),
        ),
        (
            "oracle_create_or_replace",
            json!({"source_code": "CREATE OR REPLACE TYPE BODY employee_t AS STATIC FUNCTION label RETURN VARCHAR2 AS LANGUAGE C NAME \"employee_label\" LIBRARY employee_lib; END employee_t;"}),
        ),
    ]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn create_or_replace_stored_call_specs_preview_and_apply_exactly_once() {
    for (source, object_type) in [
        (
            "CREATE OR REPLACE PACKAGE BODY emp_api AS PROCEDURE run AS LANGUAGE JAVA NAME 'EmployeeApi.run()'; END emp_api;",
            "PACKAGE BODY",
        ),
        (
            "CREATE OR REPLACE TYPE BODY employee_t AS STATIC FUNCTION label RETURN VARCHAR2 AS LANGUAGE C NAME \"employee_label\" LIBRARY employee_lib; END employee_t;",
            "TYPE BODY",
        ),
    ] {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(state.clone())),
            Some("dev".to_owned()),
            ddl_level(),
        );

        let preview = dispatcher
            .dispatch("oracle_create_or_replace", json!({ "source_code": source }))
            .expect("valid stored call specification previews");
        assert_eq!(preview["danger"], json!("DESTRUCTIVE"), "{source}");
        assert_eq!(preview["required_level"], json!("DDL"), "{source}");
        assert_eq!(preview["gate_decision"], json!("allow"), "{source}");
        assert_eq!(
            preview["detected_object"]["object_type"],
            json!(object_type),
            "{source}"
        );
        let confirm = preview["confirmation"]["confirm"]
            .as_str()
            .expect("call-spec preview mints DDL confirmation");
        assert!(state.executed.lock().expect("exec mutex").is_empty());

        let applied = dispatcher
            .dispatch(
                "oracle_create_or_replace",
                json!({
                    "source_code": source,
                    "execute": true,
                    "confirm": confirm,
                    "include_errors": false,
                }),
            )
            .expect("confirmed stored call specification applies");
        assert_eq!(applied["applied"], json!(true), "{source}");
        let executed = state.executed.lock().expect("exec mutex");
        assert_eq!(executed.len(), 1, "{source}");
        assert!(executed[0].0.ends_with(source), "{source}");
        drop(executed);
        assert_eq!(state.commits.load(Ordering::SeqCst), 1, "{source}");
    }
}

#[test]
fn create_or_replace_stored_body_refusals_never_execute() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );

    for source in [
        "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q IS BEGIN NULL; END q; END p; DROP TABLE t",
        "CREATE OR REPLACE TYPE BODY t AS MEMBER PROCEDURE q IS BEGIN EXECUTE/**/IMMEDIATE 'DROP TABLE t'; END q; END t;",
        "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q IS BEGIN NULL; END q;",
    ] {
        let preview = dispatcher
            .dispatch("oracle_create_or_replace", json!({ "source_code": source }))
            .expect("forbidden source remains inspectable as a preview");
        assert_eq!(preview["gate_decision"], json!("blocked"), "{source}");
        assert_eq!(preview["required_level"], Value::Null, "{source}");
        assert_eq!(preview["confirmation"], Value::Null, "{source}");
    }
    assert!(state.executed.lock().expect("exec mutex").is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

#[test]
fn create_or_replace_package_spec_trailing_sql_stays_fail_closed() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );
    let source = "CREATE OR REPLACE PACKAGE p AS PROCEDURE q; END; DROP TABLE t";

    let preview = dispatcher
        .dispatch("oracle_create_or_replace", json!({ "source_code": source }))
        .expect("forbidden source remains inspectable as a preview");

    assert_eq!(preview["gate_decision"], json!("blocked"));
    assert_eq!(preview["blocked_reason"]["type"], json!("forbidden"));
    assert_eq!(preview["required_level"], Value::Null);
    assert_eq!(preview["confirmation"], Value::Null);
    assert!(state.executed.lock().expect("exec mutex").is_empty());
}

#[test]
fn create_or_replace_requires_ddl_level_without_executing() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::Ddl, false),
    );

    let preview = dispatcher
        .dispatch(
            "oracle_create_or_replace",
            json!({ "source_code": "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual" }),
        )
        .expect("preview is inspectable below current level");
    assert_eq!(preview["gate_decision"], json!("require_step_up"));
    assert_eq!(preview["step_up_target"], json!("DDL"));
    assert_eq!(
        preview["next_actions"][0]["tool"],
        json!("oracle_set_session_level")
    );

    let err = dispatcher
        .dispatch(
            "oracle_create_or_replace",
            json!({
                "source_code": "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual",
                "execute": true,
                "confirm": "wrong"
            }),
        )
        .expect_err("execute is blocked before touching DB");
    assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn create_or_replace_execute_requires_confirmation() {
    assert_engine_free_compile_counterpart(&[(
        "oracle_create_or_replace",
        json!({"source_code": "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn create_or_replace_execute_requires_confirmation() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let err = dispatcher
        .dispatch(
            "oracle_create_or_replace",
            json!({
                "source_code": "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual",
                "execute": true
            }),
        )
        .expect_err("apply requires preview token");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn create_or_replace_execute_applies_and_reports_compile_errors() {
    assert_engine_free_compile_counterpart(&[(
        "oracle_create_or_replace",
        json!({"source_code": "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn create_or_replace_execute_applies_and_reports_compile_errors() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );
    let source = "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual";
    let preview = dispatcher
        .dispatch("create_or_replace", json!({ "source_code": source }))
        .expect("alias previews");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm grant");

    let before_generation = catalog_generation(&dispatcher);
    let out = dispatcher
        .dispatch(
            "create_or_replace",
            json!({ "source_code": source, "execute": true, "token": confirm }),
        )
        .expect("confirmed apply");
    assert_eq!(catalog_generation(&dispatcher), before_generation + 1);
    assert_eq!(out["applied"], json!(true));
    assert_eq!(out["committed"], json!(true));
    assert_eq!(out["detected_object"]["owner"], json!("APP"));
    assert_eq!(out["detected_object"]["name"], json!("EMP_V"));
    assert_eq!(out["errors"], json!([]));
    assert_eq!(out["error_count"], json!(0));
    assert_eq!(state.commits.load(Ordering::SeqCst), 1);
    let executed = state.executed.lock().expect("exec mutex");
    assert_eq!(executed.len(), 1);
    // A3: the executed text carries the per-statement audit marker (a leading,
    // verdict-preserving comment) followed by the exact source.
    assert!(
        executed[0].0.starts_with("/* oraclemcp llm="),
        "executed SQL should carry the A3 audit marker: {}",
        executed[0].0
    );
    // oracle-p0d6: the audit marker (and the persisted audit record it mirrors)
    // must attribute the CREATE OR REPLACE to `oracle_create_or_replace`, NOT the
    // delegated `oracle_execute`. The apply path threads the canonical tool name
    // into execute_sql so V$SQL / the audit chain / write-intents all carry it.
    assert!(
        executed[0].0.contains("tool=oracle_create_or_replace"),
        "executed SQL marker must attribute tool=oracle_create_or_replace: {}",
        executed[0].0
    );
    assert!(executed[0].0.ends_with(source));
}

#[test]
fn create_or_replace_rejects_other_sql_shapes() {
    let dispatcher = OracleDispatcher::new(Box::new(NoExecMock));
    let err = dispatcher
        .dispatch(
            "oracle_create_or_replace",
            json!({ "source_code": "ALTER TABLE t ADD (id NUMBER)" }),
        )
        .expect_err("non create-or-replace is rejected");
    assert_eq!(err.error_class, ErrorClass::SyntaxError);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn deploy_ddl_preview_uses_create_or_replace_path() {
    assert_engine_free_compile_counterpart(&[(
        "deploy_ddl",
        json!({"ddl": "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual", "wait_seconds": 3}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn deploy_ddl_preview_uses_create_or_replace_path() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(OneRowMock),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let out = dispatcher
        .dispatch(
            "deploy_ddl",
            json!({
                "name": "emp_v",
                "ddl": "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual",
                "wait_seconds": 3
            }),
        )
        .expect("deploy preview");
    assert_eq!(out["preview"], json!(true));
    assert_eq!(out["applied"], json!(false));
    assert_eq!(out["deploy_name"], json!("emp_v"));
    assert_eq!(out["wait_seconds"], json!(3));
    assert_eq!(out["compatibility_tool"], json!("deploy_ddl"));
    assert_eq!(out["detected_object"]["name"], json!("EMP_V"));
    assert_eq!(
        out["confirmation"]["tool"],
        json!("oracle_create_or_replace")
    );
}

#[test]
fn deploy_ddl_confirmed_apply_preserves_typed_and_generic_routes() {
    #[cfg(not(feature = "plsql-intelligence"))]
    assert_engine_free_compile_counterpart(&[(
        "deploy_ddl",
        json!({"ddl":"CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual", "timeout_seconds":2, "wait_seconds":7}),
    )]);
    let source_case = cfg!(feature = "plsql-intelligence").then_some((
        "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual",
        "oracle_create_or_replace",
    ));
    for (source, marker) in source_case.into_iter().chain(std::iter::once((
        "ALTER TABLE emp_stage ADD (id NUMBER)",
        "deploy_ddl",
    ))) {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(state.clone())),
            Some("dev".to_owned()),
            ddl_level(),
        );
        let mut arguments = json!({"ddl": source, "timeout_seconds": 2, "wait_seconds": 7});
        let preview = dispatcher
            .dispatch("deploy_ddl", arguments.clone())
            .expect("preview");
        arguments["execute"] = json!(true);
        arguments["confirm"] = preview["confirmation"]["confirm"].clone();
        assert!(arguments["confirm"].is_string());
        let applied = dispatcher
            .dispatch("deploy_ddl", arguments)
            .expect("apply its own grant");
        assert_eq!(applied["applied"], json!(true));
        assert_eq!(applied["committed"], json!(true));
        assert_eq!(applied["compatibility_tool"], json!("deploy_ddl"));
        assert_eq!(applied["wait_seconds"], json!(7));
        assert_eq!(state.commits.load(Ordering::SeqCst), 1);
        let executed = state.executed.lock().expect("exec mutex");
        assert_eq!(executed.len(), 1);
        assert!(executed[0].0.contains(&format!("tool={marker}")));
        assert!(executed[0].0.ends_with(source));
    }
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn deploy_ddl_create_or_replace_grants_cannot_cross_generic_execution() {
    assert_engine_free_compile_counterpart(&[
        (
            "deploy_ddl",
            json!({"ddl": "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual", "timeout_seconds": 2}),
        ),
        (
            "oracle_preview_sql",
            json!({"sql": "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual", "commit": true, "timeout_seconds": 2}),
        ),
    ]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn deploy_ddl_create_or_replace_grants_cannot_cross_generic_execution() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );
    let source = "CREATE OR REPLACE VIEW emp_v AS SELECT 1 AS id FROM dual";
    let typed = dispatcher
        .dispatch("deploy_ddl", json!({"ddl": source, "timeout_seconds": 2}))
        .expect("typed preview");
    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": source, "commit": true, "timeout_seconds": 2,
                "confirm": typed["confirmation"]["confirm"],
            }),
        )
        .expect_err("typed grant cannot authorize generic execution of the same SQL");
    assert_eq!(err.error_class, ErrorClass::RepreviewRequired);

    let generic = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({
                "sql": source, "commit": true, "timeout_seconds": 2,
            }),
        )
        .expect("generic preview");
    let err = dispatcher
        .dispatch(
            "deploy_ddl",
            json!({
                "ddl": source, "execute": true, "timeout_seconds": 2,
                "confirm": generic["execute_confirmation"]["confirm"],
            }),
        )
        .expect_err("generic grant cannot authorize typed execution of the same SQL");
    assert_eq!(err.error_class, ErrorClass::RepreviewRequired);
    assert!(state.executed.lock().expect("exec mutex").is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

#[test]
fn deploy_ddl_execute_requires_confirmation_without_executing() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let err = dispatcher
        .dispatch(
            "deploy_ddl",
            json!({
                "ddl": "CREATE TABLE emp_stage (id NUMBER)",
                "execute": true
            }),
        )
        .expect_err("deploy ddl needs confirmation");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
}

#[test]
fn deploy_ddl_rejects_dml_without_executing() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let err = dispatcher
        .dispatch(
            "deploy_ddl",
            json!({ "ddl": "UPDATE employees SET name = name WHERE employee_id = 100" }),
        )
        .expect_err("dml is not ddl deploy");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
}

#[test]
fn set_session_level_previews_before_elevating() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(CatalogOnlyNoExecMock),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
    );

    let out = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
        )
        .expect("session level preview");
    assert_eq!(out["preview"], json!(true));
    assert_eq!(out["changed"], json!(false));
    assert_eq!(out["target_level"], json!("READ_WRITE"));
    assert_eq!(out["session"]["current_level"], json!("READ_ONLY"));
    assert_eq!(out["session"]["profile_ceiling"], json!("READ_WRITE"));
    assert_eq!(out["gate"]["decision"], json!("require_step_up"));
    assert_eq!(
        out["confirmation"]["tool"],
        json!("oracle_set_session_level")
    );
    assert!(out["confirmation"]["confirm"].as_str().is_some());

    let write = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({ "sql": "DELETE FROM t WHERE id = 1" }),
        )
        .expect("preview write after level preview only");
    assert_eq!(write["gate_decision"], json!("require_step_up"));
}

#[test]
fn preview_elevate_then_confirmed_ddl_uses_the_same_live_dispatcher() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("ddl-ladder-regression".into()),
        SessionLevelState::new(OperatingLevel::Admin, false),
    );
    let sql = "CREATE TABLE APP.LADDER_FACT_T (ID NUMBER)";
    let blocked = dispatcher
        .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
        .unwrap();
    assert_eq!(blocked["gate_decision"], "require_step_up");
    assert!(blocked["execute_confirmation"].is_null());
    let elevation = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({"level":"DDL","ttl_seconds":60}),
        )
        .unwrap();
    let applied = dispatcher.dispatch("oracle_set_session_level", json!({"level":"DDL","ttl_seconds":60,"execute":true,"confirm":elevation["confirmation"]["confirm"]})).unwrap();
    assert_eq!(applied["session"]["current_level"], "DDL");
    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
        .unwrap();
    let result = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":sql,"commit":true,"confirm":preview["execute_confirmation"]["confirm"]}),
        )
        .unwrap();
    assert_eq!(result["executed"], true);
    assert_eq!(result["committed"], true);
    assert_eq!(state.executed.lock().unwrap().len(), 1);
    let status = dispatcher
        .dispatch("oracle_set_session_level", json!({"action":"status"}))
        .unwrap();
    assert_eq!(status["session"]["current_level"], "DDL");
}

#[test]
fn set_session_level_requires_confirmation_to_apply() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(CatalogOnlyNoExecMock),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
    );

    let err = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60, "execute": true }),
        )
        .expect_err("elevation requires preview token");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);

    let preview = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
        )
        .expect("preview supplies token");
    assert_eq!(preview.get("elevation_expires_unix"), None);
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm grant");
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    let applied = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60, "execute": true, "token": confirm }),
        )
        .expect("confirmed elevation applies");
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_secs();
    assert_eq!(applied["changed"], json!(true));
    assert_eq!(applied["session"]["current_level"], json!("READ_WRITE"));
    assert_eq!(applied["session"]["has_active_elevation"], json!(true));
    let expiry = applied["elevation_expires_unix"]
        .as_u64()
        .expect("applied elevation carries an absolute server expiry");
    assert!(expiry >= before.saturating_add(60));
    assert!(expiry <= after.saturating_add(60));

    let write = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({ "sql": "DELETE FROM t WHERE id = 1" }),
        )
        .expect("write is now within current session level");
    assert_eq!(write["gate_decision"], json!("allow"));
    assert!(write["execute_confirmation"]["confirm"].as_str().is_some());
}

#[test]
fn elevation_expiry_is_derived_from_the_wall_sample_taken_before_authority_install() {
    let mut session = SessionLevelState::new(OperatingLevel::ReadWrite, false);

    let expiry =
        install_escalation_window(&mut session, OperatingLevel::ReadWrite, 60, 1_700_000_000)
            .expect("elevation installs");

    assert_eq!(expiry, 1_700_000_060);
    assert_eq!(session.effective_level(), OperatingLevel::ReadWrite);
    assert!(session.has_active_elevation());
}

#[test]
fn set_session_level_can_lower_without_confirmation() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let preview = dispatcher
        .dispatch("oracle_set_session_level", json!({ "level": "READ_WRITE" }))
        .expect("lowering preview");
    assert_eq!(preview["preview"], json!(true));
    assert_eq!(preview["gate"]["decision"], json!("allow_lowering"));
    assert_eq!(preview["confirmation"], Value::Null);

    let lowered = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "action": "apply" }),
        )
        .expect("lowering applies without confirmation");
    assert_eq!(lowered["changed"], json!(true));
    assert_eq!(lowered["session"]["current_level"], json!("READ_WRITE"));

    let ddl = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({ "sql": "CREATE TABLE t (id NUMBER)" }),
        )
        .expect("ddl now requires step-up again");
    assert_eq!(ddl["gate_decision"], json!("require_step_up"));
}

#[test]
fn set_session_level_cannot_exceed_profile_ceiling() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("ro".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadOnly, true),
    );

    let preview = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
        )
        .expect("blocked preview is still inspectable");
    assert_eq!(preview["preview"], json!(true));
    assert_eq!(preview["gate"]["decision"], json!("blocked"));
    assert_eq!(preview["confirmation"], Value::Null);
    assert_eq!(
        preview["next_actions"][0]["tool"],
        json!("oracle_list_profiles")
    );

    let err = dispatcher
            .dispatch(
                "oracle_set_session_level",
                json!({ "level": "READ_WRITE", "ttl_seconds": 60, "execute": true, "confirm": "wrong" }),
            )
            .expect_err("ceiling blocks even with execute=true");
    assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow);
}

#[test]
fn oauth_read_scope_blocks_write_tool_even_when_session_is_elevated() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let read = scope_grant("oracle:read");
    let sql = "UPDATE employees SET salary = salary WHERE employee_id = 100";
    let err = dispatcher
        .dispatch_with_context(
            "oracle_execute",
            json!({
                "sql": sql,
                "commit": true,
                "confirm": "wrong"
            }),
            DispatchContext::with_scope_grant(&read),
        )
        .expect_err("read-scoped HTTP token must block write tools before DB access");

    assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow);
    assert!(
        err.message.contains("READ_WRITE"),
        "message should name the blocked required level: {}",
        err.message
    );
    assert!(
        err.message.contains("READ_ONLY"),
        "message should name the scoped ceiling: {}",
        err.message
    );
}

#[test]
fn oauth_read_scope_does_not_persistently_lower_session_level() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
    );
    let read = scope_grant("oracle:read");

    let scoped = dispatcher
        .dispatch_with_context(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
            DispatchContext::with_scope_grant(&read),
        )
        .expect("scoped blocked preview is inspectable");
    assert_eq!(scoped["gate"]["decision"], json!("blocked"));
    assert_eq!(scoped["session"]["profile_ceiling"], json!("READ_ONLY"));
    assert_eq!(scoped["confirmation"], Value::Null);

    let unscoped = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
        )
        .expect("later unscoped request still sees the profile ceiling");
    assert_eq!(unscoped["gate"]["decision"], json!("require_step_up"));
    assert_eq!(unscoped["session"]["profile_ceiling"], json!("READ_WRITE"));
    assert!(unscoped["confirmation"]["confirm"].as_str().is_some());
}

#[test]
fn oauth_admin_scope_cannot_exceed_profile_max_level() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let admin = scope_grant("oracle:admin");

    let preview = dispatcher
        .dispatch_with_context(
            "oracle_preview_sql",
            json!({ "sql": "CREATE TABLE scoped_test (id NUMBER)" }),
            DispatchContext::with_scope_grant(&admin),
        )
        .expect("DDL preview is inspectable");
    assert_eq!(preview["gate_decision"], json!("blocked"));
    assert_eq!(preview["blocked_reason"]["type"], json!("exceeds_ceiling"));
    assert_eq!(preview["blocked_reason"]["required"], json!("DDL"));
    assert_eq!(preview["blocked_reason"]["ceiling"], json!("READ_WRITE"));
    assert_eq!(preview["profile_ceiling"], json!("READ_WRITE"));
}

#[test]
fn oauth_admin_scope_keeps_protected_profile_read_only() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("prod".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadOnly, true),
    );
    let admin = scope_grant("oracle:admin");

    let preview = dispatcher
        .dispatch_with_context(
            "oracle_preview_sql",
            json!({ "sql": "DELETE FROM important_table" }),
            DispatchContext::with_scope_grant(&admin),
        )
        .expect("blocked preview is inspectable");
    assert_eq!(preview["gate_decision"], json!("blocked"));
    assert_eq!(preview["blocked_reason"]["type"], json!("exceeds_ceiling"));
    assert_eq!(preview["blocked_reason"]["required"], json!("READ_WRITE"));
    assert_eq!(preview["blocked_reason"]["ceiling"], json!("READ_ONLY"));
    assert_eq!(preview["profile_ceiling"], json!("READ_ONLY"));
    assert_eq!(preview["protected"], json!(true));
}

#[test]
fn write_compatibility_aliases_share_session_level_gate() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(CatalogOnlyNoExecMock),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
    );

    let preview = dispatcher
        .dispatch(
            "enable_writes",
            json!({ "ttl_seconds": 60, "db": "ignored" }),
        )
        .expect("enable_writes previews READ_WRITE elevation");
    assert_eq!(preview["preview"], json!(true));
    assert_eq!(preview["target_level"], json!("READ_WRITE"));
    assert_eq!(preview["confirmation"]["tool"], json!("enable_writes"));
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm grant");

    let applied = dispatcher
        .dispatch(
            "enable_writes",
            json!({ "ttl_seconds": 60, "execute": true, "confirm": confirm }),
        )
        .expect("enable_writes applies with confirmation");
    assert_eq!(applied["session"]["current_level"], json!("READ_WRITE"));

    let dropped = dispatcher
        .dispatch("disable_writes", json!({}))
        .expect("disable_writes drops immediately");
    assert_eq!(dropped["changed"], json!(true));
    assert_eq!(dropped["session"]["current_level"], json!("READ_ONLY"));

    let write = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({ "sql": "DELETE FROM t WHERE id = 1" }),
        )
        .expect("write requires step-up again");
    assert_eq!(write["gate_decision"], json!("require_step_up"));
}

#[test]
fn preview_sql_includes_execute_confirmation_for_allowed_write() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(CatalogOnlyNoExecMock),
        Some("dev".to_owned()),
        read_write_level(),
    );

    let preview = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({ "sql": "UPDATE employees SET name = name WHERE employee_id = 100" }),
        )
        .expect("preview write");
    assert_eq!(preview["gate_decision"], json!("allow"));
    assert_eq!(
        preview["execute_confirmation"]["tool"],
        json!("oracle_execute")
    );
    assert_eq!(preview["execute_confirmation"]["commit"], json!(false));
    assert_eq!(
        preview["execute_confirmation"]["required_level"],
        json!("READ_WRITE")
    );
    let confirm = preview["execute_confirmation"]["confirm"]
        .as_str()
        .expect("token");
    assert!(
        confirm.starts_with("xgrant-") && confirm.contains('.'),
        "confirm should be an opaque signed grant reference: {confirm}"
    );
    assert_eq!(
        preview["next_actions"][0]["intent"],
        json!("rollback_preview")
    );
    assert_eq!(preview["next_actions"][0]["tool"], json!("oracle_execute"));
    assert_eq!(preview["next_actions"][0]["args"]["commit"], json!(false));
    assert_eq!(
        preview["next_actions"][1]["intent"],
        json!("preview_for_commit")
    );
    assert_eq!(preview["next_actions"][1]["args"]["commit"], json!(true));
    assert!(preview["next_actions"][1]["args"].get("confirm").is_none());
}

#[test]
fn confirmation_grants_are_opaque_non_deterministic_references() {
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::new(ExecState::default()))),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let first = preview_confirm(&dispatcher, sql);
    let second = preview_confirm(&dispatcher, sql);
    assert_ne!(
        first, second,
        "same statement previews mint distinct single-use grant references"
    );
    for confirm in [&first, &second] {
        assert!(
            confirm.starts_with("xgrant-") && confirm.contains('.'),
            "confirm should be an opaque signed grant reference: {confirm}"
        );
        assert_ne!(
            confirm.len(),
            16,
            "legacy deterministic 16-hex confirmation MAC must stay retired"
        );
    }
}

#[test]
fn execute_confirmation_preserves_semantic_whitespace_before_database_io() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let approved = "UPDATE \"A  B\" SET x = 1";
    let different_object = "UPDATE \"A B\" SET x = 1";
    let confirm = preview_confirm(&dispatcher, approved);

    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": different_object,
                "commit": true,
                "confirm": confirm,
            }),
        )
        .expect_err("grant for a two-space identifier cannot authorize a one-space identifier");
    assert_eq!(err.error_class, ErrorClass::RepreviewRequired);
    assert!(err.message.contains("different SQL or execution envelope"));
    assert!(
        state.executed.lock().expect("exec mutex").is_empty(),
        "digest mismatch must fail before Oracle execution"
    );
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);

    let out = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": approved,
                "commit": true,
                "confirm": confirm,
            }),
        )
        .expect("a non-consuming mismatch leaves the exact grant usable");
    assert_eq!(out["committed"], json!(true));
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
    assert_eq!(state.commits.load(Ordering::SeqCst), 1);
}

#[test]
fn session_level_grant_is_lane_bound_and_not_recomputable() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
    );
    let lane_a = DispatchContext::default()
        .with_http_session_id("sess-a")
        .with_principal_key("oauth:user-a")
        .with_lane_identity("lane-a", 1);
    let lane_b = DispatchContext::default()
        .with_http_session_id("sess-a")
        .with_principal_key("oauth:user-a")
        .with_lane_identity("lane-b", 1);

    let preview = dispatcher
        .dispatch_with_context(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
            lane_a,
        )
        .expect("lane a previews elevation");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("session-level grant")
        .to_owned();
    assert!(
        confirm.starts_with("xgrant-") && confirm.contains('.'),
        "session-level confirm should be an opaque signed grant reference: {confirm}"
    );

    let err = dispatcher
        .dispatch_with_context(
            "oracle_set_session_level",
            json!({
                "level": "READ_WRITE",
                "ttl_seconds": 60,
                "execute": true,
                "confirm": confirm.clone(),
            }),
            lane_b,
        )
        .expect_err("a different lane cannot consume lane a's grant");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);

    let applied = dispatcher
        .dispatch_with_context(
            "oracle_set_session_level",
            json!({
                "level": "READ_WRITE",
                "ttl_seconds": 60,
                "execute": true,
                "confirm": confirm,
            }),
            lane_a,
        )
        .expect("lane a can still consume its grant");
    assert_eq!(applied["changed"], json!(true));
    assert_eq!(applied["session"]["current_level"], json!("READ_WRITE"));
}

#[test]
fn execute_rolls_back_dml_by_default() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );

    let out = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": "UPDATE employees SET name = name WHERE employee_id = :1",
                "binds": [100]
            }),
        )
        .expect("execute rollback");
    assert_eq!(out["executed"], json!(true));
    assert_eq!(out["committed"], json!(false));
    assert_eq!(out["rolled_back"], json!(true));
    assert_eq!(out["rows_affected"], json!(3));
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
    let executed = state.executed.lock().expect("exec mutex");
    assert_eq!(executed.len(), 1);
    assert_eq!(executed[0].1, vec![OracleBind::I64(100)]);
}

#[test]
fn issue47_desync_dml_returns_typed_outcome_without_replay() {
    let state = Arc::new(ExecState::default());
    *state.execute_error.lock().expect("execute error mutex") = Some(DbError::ConnectionLost(
        "synthetic protocol desynchronization".to_owned(),
    ));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    );

    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": "UPDATE employees SET name = name WHERE employee_id = :1",
                "binds": [100]
            }),
        )
        .expect_err("a desynchronized mutation must return, never retry");
    assert_eq!(error.error_class, ErrorClass::Transient);
    assert_eq!(
        error.statement_outcome,
        Some(StatementOutcome::ProtocolUnsynchronized)
    );
    assert_eq!(
        state.executed.lock().expect("exec mutex").len(),
        1,
        "a mutation with an uncertain wire outcome must never be replayed"
    );
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
}

fn killed_wire() -> DbError {
    DbError::ConnectionLost("ORA-03113: end-of-file on communication channel".to_owned())
}

#[test]
fn issue47_killed_session_dml_reports_unexecuted_preflight_without_replay() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    );
    state.wire_lost.store(true, Ordering::SeqCst);

    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "UPDATE employees SET name = name WHERE employee_id = 1" }),
        )
        .expect_err("a killed session cannot run a governed DML");
    assert_eq!(error.error_class, ErrorClass::ConnectionFailed, "{error:?}");
    assert_eq!(
        error.statement_outcome,
        Some(StatementOutcome::ProtocolUnsynchronized)
    );
    assert!(
        error.message.contains("no statement was executed"),
        "{}",
        error.message
    );
    assert!(
        !error.next_steps.iter().any(|step| step.contains("retry")),
        "a mutation must not be offered a retry: {:?}",
        error.next_steps
    );
    assert!(
        state.executed.lock().expect("exec mutex").is_empty(),
        "the killed DML must never reach execute"
    );
}

#[test]
fn issue47_ddl_desync_returns_ddl_outcome_unknown() {
    let state = Arc::new(ExecState::default());
    *state.execute_error.lock().expect("execute error mutex") = Some(DbError::ConnectionLost(
        "synthetic protocol desynchronization".to_owned(),
    ));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        ddl_level(),
    );
    let sql = "CREATE TABLE issue47_desync_probe (id NUMBER)";
    let confirm = preview_confirm(&dispatcher, sql);
    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirm": confirm }),
        )
        .expect_err("a DDL wire loss has an outcome Oracle rollback cannot establish");
    assert_eq!(error.error_class, ErrorClass::ConnectionFailed);
    assert_eq!(
        error.statement_outcome,
        Some(StatementOutcome::DdlOutcomeUnknown)
    );
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
}

#[test]
fn caller_transaction_control_is_refused_before_database_io() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    );

    for (sql, commit) in [
        ("COMMIT", false),
        ("ROLLBACK TO SAVEPOINT before_change", false),
        ("SAVEPOINT before_change", false),
        ("SET TRANSACTION READ WRITE", false),
        (
            "BEGIN UPDATE employees SET name = name WHERE employee_id = 100; COMMIT; END;",
            false,
        ),
        (
            "BEGIN UPDATE employees SET name = name WHERE employee_id = 100; COMMIT; END;",
            true,
        ),
    ] {
        let err = dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": sql, "commit": commit, "confirm": "irrelevant" }),
            )
            .expect_err("caller transaction boundaries are never executable");
        assert_eq!(err.error_class, ErrorClass::ForbiddenStatement, "{sql:?}");
        assert!(
            err.message.contains("server owns"),
            "refusal must explain transaction ownership: {err:?}"
        );
    }

    assert!(state.executed.lock().expect("exec mutex").is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

#[test]
fn opaque_plsql_calls_are_refused_before_database_io() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    );

    for sql in [
        "BEGIN DBMS_UTILITY.EXEC_DDL_STATEMENT('DROP TABLE protected_target'); END;",
        "BEGIN dbms_utility /* gap */ . execute_ddl_statement('DROP ' || 'TABLE protected_target'); END;",
        "BEGIN :embedding := DBMS_VECTOR.UTL_TO_EMBEDDING(:txt); END;",
        "CALL app_admin.run_ddl('protected_target')",
        "BEGIN app_admin.run_ddl; END;",
    ] {
        let err = dispatcher
            .dispatch("oracle_execute", json!({ "sql": sql }))
            .expect_err("an unproven routine cannot inherit READ_WRITE authority");
        assert_eq!(err.error_class, ErrorClass::ForbiddenStatement, "{sql:?}");
    }

    assert!(state.executed.lock().expect("exec mutex").is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

#[test]
fn preview_sql_default_edition_flip_operator_only_no_token() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("admin".to_owned()),
        admin_level(),
    );
    for sql in [
        "ALTER DATABASE DEFAULT EDITION = next_ed",
        "alter\ndatabase\ndefault\nedition = next_ed",
        "ALTER /* gap */ DATABASE DEFAULT /* gap */ EDITION = \"Next Ed\"",
        "ALTER DATABASE appdb DEFAULT EDITION = next_ed",
        "ALTER PLUGGABLE DATABASE DEFAULT EDITION = next_ed;",
    ] {
        let preview = dispatcher
            .dispatch("oracle_preview_sql", json!({ "sql": sql }))
            .expect("forbidden SQL remains inspectable in preview");
        assert_eq!(preview["gate_decision"], json!("blocked"), "{sql:?}");
        assert_eq!(
            preview["reason_category"],
            json!("OPERATOR_ONLY_STATEMENT"),
            "{sql:?}"
        );
        assert!(preview["execute_confirmation"].is_null(), "{sql:?}");
        assert!(
            preview["next_actions"]
                .as_array()
                .is_some_and(|actions| actions
                    .iter()
                    .all(|action| action["tool"] != "oracle_execute")),
            "no executable continuation may be offered for {sql:?}"
        );
    }
    assert!(state.queried.lock().expect("query mutex").is_empty());
    assert!(state.executed.lock().expect("execute mutex").is_empty());
}

#[test]
fn execute_default_edition_flip_operator_only_at_admin_zero_db_io() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("admin".to_owned()),
        admin_level(),
    );
    for sql in [
        "ALTER DATABASE DEFAULT EDITION = next_ed",
        "ALTER DATABASE \"DB One\" DEFAULT EDITION = \"Next Ed\"",
        "ALTER PLUGGABLE DATABASE DEFAULT EDITION = next_ed",
        "ALTER /* gap */ DATABASE DEFAULT /* gap */ EDITION = next_ed;",
    ] {
        let error = dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": sql, "commit": true, "confirm": "irrelevant" }),
            )
            .expect_err("agent SQL cannot change the database default edition");
        assert_eq!(error.error_class, ErrorClass::ForbiddenStatement, "{sql:?}");
        assert_eq!(
            error
                .structured_reason
                .as_ref()
                .map(|reason| reason.category),
            Some(ReasonCategory::OperatorOnlyStatement),
            "{sql:?}"
        );
    }
    assert!(state.queried.lock().expect("query mutex").is_empty());
    assert!(state.executed.lock().expect("execute mutex").is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

#[test]
fn non_allowlisted_alter_session_is_refused_before_database_io() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    );

    for sql in [
        "ALTER SESSION SET CONTAINER = CDB$ROOT",
        "ALTER SESSION SET SQL_TRACE = TRUE",
        "ALTER SESSION SET EVENTS = '10046 trace name context forever, level 12'",
        "ALTER SESSION SET \"_PRIVATE_PARAMETER\" = TRUE",
        "ALTER SESSION DISABLE GUARD",
        "ALTER SESSION SET CURRENT_SCHEMA=HR/**/SQL_TRACE=TRUE",
        "/* oraclemcp audit */ ALTER/**/SESSION SET CONTAINER = CDB$ROOT",
    ] {
        let preview = dispatcher
            .dispatch("oracle_preview_sql", json!({ "sql": sql }))
            .expect("a forbidden preview remains inspectable");
        assert_eq!(preview["gate_decision"], json!("blocked"), "{sql:?}");
        assert_eq!(
            preview["blocked_reason"]["type"],
            json!("forbidden"),
            "{sql:?}"
        );
        assert!(preview["execute_confirmation"].is_null(), "{sql:?}");

        let err = dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": sql, "commit": true, "confirm": "irrelevant" }),
            )
            .expect_err("non-allowlisted session state is never executable");
        assert_eq!(err.error_class, ErrorClass::ForbiddenStatement, "{sql:?}");
    }

    assert!(state.executed.lock().expect("exec mutex").is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

#[test]
fn allowlisted_alter_session_requires_confirmation_even_with_rollback_default() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let sql = "ALTER SESSION SET CURRENT_SCHEMA = APP";

    let err = dispatcher
        .dispatch("oracle_execute", json!({ "sql": sql }))
        .expect_err("persistent session state requires exact-statement review");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);
    assert!(err.message.contains("non-transactional effect"), "{err:?}");
    assert!(state.executed.lock().expect("exec mutex").is_empty());

    let confirm = preview_confirm_with_args(&dispatcher, json!({ "sql": sql, "commit": false }));
    let before_generation = catalog_generation(&dispatcher);
    let out = dispatcher
        .dispatch("oracle_execute", json!({ "sql": sql, "confirm": confirm }))
        .expect("reviewed allowlisted setting executes");
    assert_eq!(catalog_generation(&dispatcher), before_generation + 1);
    assert_eq!(out["committed"], json!(false));
    assert_eq!(out["rolled_back"], json!(true));
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
}

#[test]
fn query_timeout_override_is_restored_after_call() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        default_read_only_level(),
    );

    let out = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT 1 AS id FROM dual",
                "timeout_seconds": 17
            }),
        )
        .expect("query with timeout");
    assert_eq!(out["row_count"], json!(0));
    let timeouts = state.call_timeout_sets.lock().expect("timeout sets mutex");
    assert_eq!(timeouts.as_slice(), &[Some(Duration::from_secs(17)), None]);
}

#[test]
fn query_timeout_override_cannot_widen_profile_timeout() {
    let state = Arc::new(ExecState::default());
    *state.current_call_timeout.lock().expect("timeout mutex") = Some(Duration::from_secs(10));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        default_read_only_level(),
    )
    .with_request_timeout(Some(Duration::from_secs(10)));

    let out = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT 1 AS id FROM dual",
                "timeout_seconds": 17
            }),
        )
        .expect("query with timeout");
    assert_eq!(out["row_count"], json!(0));
    let timeouts = state.call_timeout_sets.lock().expect("timeout sets mutex");
    assert!(
        timeouts.is_empty(),
        "an equal-or-looser override must not churn the existing profile limit"
    );
    drop(timeouts);
    assert_eq!(
        *state.current_call_timeout.lock().expect("timeout mutex"),
        Some(Duration::from_secs(10)),
        "the profile's tighter timeout remains installed"
    );
}

#[test]
fn zero_timeout_is_rejected_before_normal_dispatch_reaches_oracle() {
    let timeout_tools: Vec<String> = crate::registry::tool_registry()
        .tools
        .into_iter()
        .filter(|tool| {
            tool.input_schema
                .as_ref()
                .and_then(|schema| schema.get("properties"))
                .and_then(Value::as_object)
                .is_some_and(|properties| properties.contains_key("timeout_seconds"))
        })
        .map(|tool| tool.name)
        .collect();
    assert!(
        !timeout_tools.is_empty(),
        "this regression must exercise every tool that advertises timeout_seconds"
    );

    for tool in timeout_tools {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
        );

        let error = dispatcher
            .dispatch(&tool, json!({ "timeout_seconds": 0 }))
            .expect_err("an explicit zero timeout is rejected before tool dispatch");
        assert_eq!(error.error_class, ErrorClass::InvalidArguments, "{tool}");
        assert_eq!(
            error.message, "timeout_seconds must be at least 1 when provided",
            "{tool}"
        );
        assert!(
            state.queried.lock().expect("query mutex").is_empty(),
            "{tool} must reject before query I/O"
        );
        assert!(
            state.executed.lock().expect("exec mutex").is_empty(),
            "{tool} must reject before execute I/O"
        );
    }
}

#[test]
fn zero_timeout_is_rejected_before_streaming_query_reaches_oracle() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        default_read_only_level(),
    );
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    let outcome = runtime.block_on(async {
        let cx = Cx::current().expect("block_on installs a current Cx");
        let (frames, _receiver) = mpsc::channel(1);
        dispatcher
            .dispatch_stream(
                &cx,
                DispatchContext::default(),
                "oracle_query",
                json!({
                    "sql": "SELECT 1 FROM dual",
                    "streaming": true,
                    "timeout_seconds": 0,
                }),
                frames,
            )
            .await
    });
    let Outcome::Err(error) = outcome else {
        panic!("streaming query with zero timeout must be rejected");
    };
    assert_eq!(error.error_class, ErrorClass::InvalidArguments);
    assert_eq!(
        error.message,
        "timeout_seconds must be at least 1 when provided"
    );
    assert!(state.queried.lock().expect("query mutex").is_empty());
    assert!(state.executed.lock().expect("exec mutex").is_empty());
}

#[derive(Default)]
struct QueryCostQuotaState {
    request_quota: Mutex<Option<DbRequestQuota>>,
    observed_costs: Mutex<Vec<Option<u64>>>,
}

struct QueryCostQuotaMock {
    state: Arc<QueryCostQuotaState>,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for QueryCostQuotaMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            session_user: Some("APP".to_owned()),
            current_schema: Some("APP".to_owned()),
            db_unique_name: Some("MOCKDB".to_owned()),
            service_name: Some("MOCKSVC".to_owned()),
            ..OracleConnectionInfo::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        let normalized = sql.to_ascii_lowercase();
        if normalized.contains("dbms_xplan.display") {
            return Ok(vec![OracleRow {
                columns: vec![(
                    "PLAN_TABLE_OUTPUT".to_owned(),
                    OracleCell::new("VARCHAR2", Some("mock plan".to_owned())),
                )],
            }]);
        }
        if normalized.contains("from sys.plan_table$") {
            return Ok(vec![plan_cost_row(Some("0"), Some("1"))]);
        }
        if sql.contains("SELECT 1 FROM dual") {
            let observed = self
                .state
                .request_quota
                .lock()
                .expect("request quota mutex")
                .clone()
                .expect("dispatch installed a DB request quota")
                .cost_remaining();
            self.state
                .observed_costs
                .lock()
                .expect("observed costs mutex")
                .push(observed);
        }
        Ok(Vec::new())
    }

    async fn execute(&self, _cx: &Cx, _sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    fn request_quota(&self, _cx: &Cx) -> Result<Option<DbRequestQuota>, DbError> {
        Ok(self
            .state
            .request_quota
            .lock()
            .expect("request quota mutex")
            .clone())
    }

    fn set_request_quota(&self, _cx: &Cx, quota: Option<DbRequestQuota>) -> Result<(), DbError> {
        *self
            .state
            .request_quota
            .lock()
            .expect("request quota mutex") = quota;
        Ok(())
    }
}

#[test]
fn query_cost_limit_does_not_consume_db_request_quota() {
    let state = Arc::new(QueryCostQuotaState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(QueryCostQuotaMock {
            state: Arc::clone(&state),
        }),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_max_query_cost(Some(120));

    dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT 1 FROM dual",
                "max_query_cost": 1_000,
                "allow_plan_table_write": true
            }),
        )
        .expect("query succeeds with a widened per-call cost request");
    dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT 1 FROM dual",
                "max_query_cost": 70,
                "allow_plan_table_write": true
            }),
        )
        .expect("query succeeds with a lowered per-call cost request");

    let observed = state.observed_costs.lock().expect("observed costs mutex");
    assert_eq!(observed.len(), 2);
    assert!(
        observed.iter().all(Option::is_none),
        "optimizer cost caps use plan estimates, not DB request checkpoint quotas: {observed:?}"
    );
}

fn plan_cost_row(id: Option<&str>, cost: Option<&str>) -> OracleRow {
    plan_cost_row_with(id, cost, None, None, None, None, None, None)
}

#[allow(clippy::too_many_arguments)]
fn plan_cost_row_with(
    id: Option<&str>,
    cost: Option<&str>,
    operation: Option<&str>,
    options: Option<&str>,
    object_owner: Option<&str>,
    object_name: Option<&str>,
    access_predicates: Option<&str>,
    filter_predicates: Option<&str>,
) -> OracleRow {
    OracleRow {
        columns: vec![
            (
                "ID".to_owned(),
                OracleCell::new("NUMBER", id.map(str::to_owned)),
            ),
            (
                "OPERATION".to_owned(),
                OracleCell::new("VARCHAR2", operation.map(str::to_owned)),
            ),
            (
                "OPTIONS".to_owned(),
                OracleCell::new("VARCHAR2", options.map(str::to_owned)),
            ),
            (
                "OBJECT_OWNER".to_owned(),
                OracleCell::new("VARCHAR2", object_owner.map(str::to_owned)),
            ),
            (
                "OBJECT_NAME".to_owned(),
                OracleCell::new("VARCHAR2", object_name.map(str::to_owned)),
            ),
            (
                "COST".to_owned(),
                OracleCell::new("NUMBER", cost.map(str::to_owned)),
            ),
            (
                "CARDINALITY".to_owned(),
                OracleCell::new("NUMBER", Some("1".to_owned())),
            ),
            (
                "BYTES".to_owned(),
                OracleCell::new("NUMBER", Some("8".to_owned())),
            ),
            (
                "ACCESS_PREDICATES".to_owned(),
                OracleCell::new("VARCHAR2", access_predicates.map(str::to_owned)),
            ),
            (
                "FILTER_PREDICATES".to_owned(),
                OracleCell::new("VARCHAR2", filter_predicates.map(str::to_owned)),
            ),
        ],
    }
}

#[derive(Clone, Copy)]
enum PlanCostFixture {
    Root(Option<i64>),
    RootWithPredicate(i64),
    NoRoot,
}

struct QueryCostGateState {
    root: PlanCostFixture,
    explain_writes: AtomicUsize,
    plan_cost_reads: AtomicUsize,
    actual_reads: AtomicUsize,
    rollbacks: AtomicUsize,
}

impl QueryCostGateState {
    fn new(root: PlanCostFixture) -> Self {
        Self {
            root,
            explain_writes: AtomicUsize::new(0),
            plan_cost_reads: AtomicUsize::new(0),
            actual_reads: AtomicUsize::new(0),
            rollbacks: AtomicUsize::new(0),
        }
    }
}

struct QueryCostGateMock {
    state: Arc<QueryCostGateState>,
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for QueryCostGateMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            session_user: Some("APP".to_owned()),
            current_schema: Some("APP".to_owned()),
            db_unique_name: Some("MOCKDB".to_owned()),
            service_name: Some("MOCKSVC".to_owned()),
            ..OracleConnectionInfo::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        let normalized = sql.to_ascii_lowercase();
        if normalized.contains("dbms_xplan.display") {
            return Ok(vec![OracleRow {
                columns: vec![(
                    "PLAN_TABLE_OUTPUT".to_owned(),
                    OracleCell::new("VARCHAR2", Some("mock plan".to_owned())),
                )],
            }]);
        }
        if normalized.contains("from sys.plan_table$") {
            self.state.plan_cost_reads.fetch_add(1, Ordering::SeqCst);
            return match self.state.root {
                PlanCostFixture::Root(cost) => Ok(vec![plan_cost_row(
                    Some("0"),
                    cost.map(|value| value.to_string()).as_deref(),
                )]),
                PlanCostFixture::RootWithPredicate(cost) => Ok(vec![
                    plan_cost_row_with(
                        Some("0"),
                        Some(&cost.to_string()),
                        Some("SELECT STATEMENT"),
                        None,
                        None,
                        None,
                        None,
                        None,
                    ),
                    plan_cost_row_with(
                        Some("1"),
                        Some(&cost.to_string()),
                        Some("TABLE ACCESS"),
                        Some("FULL"),
                        Some("APP"),
                        Some("ORDERS"),
                        None,
                        Some("\"STATUS\"='shipped-secret' AND \"AMOUNT\">12345"),
                    ),
                ]),
                PlanCostFixture::NoRoot => Ok(vec![plan_cost_row(Some("1"), Some("10"))]),
            };
        }
        if normalized.contains("select 1 from dual") {
            self.state.actual_reads.fetch_add(1, Ordering::SeqCst);
            return Ok(vec![OracleRow {
                columns: vec![(
                    "VALUE".to_owned(),
                    OracleCell::new("NUMBER", Some("1".to_owned())),
                )],
            }]);
        }
        Ok(Vec::new())
    }

    async fn execute(&self, _cx: &Cx, sql: &str, _binds: &[OracleBind]) -> Result<u64, DbError> {
        if sql.starts_with("EXPLAIN PLAN SET STATEMENT_ID") {
            self.state.explain_writes.fetch_add(1, Ordering::SeqCst);
        }
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        self.state.rollbacks.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn query_cost_dispatcher(
    root: PlanCostFixture,
    max_query_cost: u64,
) -> (OracleDispatcher, Arc<QueryCostGateState>) {
    let state = Arc::new(QueryCostGateState::new(root));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(QueryCostGateMock {
            state: Arc::clone(&state),
        }),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_max_query_cost(Some(max_query_cost));
    (dispatcher, state)
}

fn cumulative_query_cost_dispatcher(
    root: PlanCostFixture,
    max_cost: u64,
) -> (OracleDispatcher, Arc<QueryCostGateState>, tempfile::TempDir) {
    let state = Arc::new(QueryCostGateState::new(root));
    let root = tempfile::tempdir().expect("temporary durable budget root");
    let file_store = FileStore::open(root.path()).expect("open durable budget root");
    let owner = file_store
        .acquire_service_owner("cumulative-query-cost-test")
        .expect("acquire durable budget owner");
    let store = Arc::new(
        QueryCostBudgetStore::open_with_owner(owner).expect("open cumulative budget store"),
    );
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(QueryCostGateMock {
            state: Arc::clone(&state),
        }),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_cumulative_query_cost_budget(Some(CumulativeQueryCostBudgetConfig {
        max_cost,
        window_seconds: 60,
    }))
    .with_query_cost_budget_store(store);
    (dispatcher, state, root)
}

#[test]
fn query_cost_gate_requires_explicit_plan_table_opt_in_before_db() {
    let (dispatcher, state) = query_cost_dispatcher(PlanCostFixture::Root(Some(2)), 50_000);
    let err = dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect_err("cost gate must not silently write PLAN_TABLE");

    assert_eq!(err.error_class, ErrorClass::PolicyDenied);
    assert!(err.message.contains("PLAN_TABLE"), "{err:?}");
    assert_eq!(state.explain_writes.load(Ordering::SeqCst), 0);
    assert_eq!(state.plan_cost_reads.load(Ordering::SeqCst), 0);
    assert_eq!(state.actual_reads.load(Ordering::SeqCst), 0);
}

#[test]
fn query_cost_gate_refuses_over_ceiling_before_select() {
    let (dispatcher, state) = query_cost_dispatcher(PlanCostFixture::Root(Some(190_000)), 50_000);
    let err = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true
            }),
        )
        .expect_err("cost above ceiling refuses");

    assert_eq!(err.error_class, ErrorClass::PolicyDenied);
    assert!(err.message.contains("query_cost_exceeded"), "{err:?}");
    assert_eq!(state.explain_writes.load(Ordering::SeqCst), 1);
    assert_eq!(state.plan_cost_reads.load(Ordering::SeqCst), 1);
    assert_eq!(state.actual_reads.load(Ordering::SeqCst), 0);
    assert_eq!(
        state.rollbacks.load(Ordering::SeqCst),
        1,
        "PLAN_TABLE diagnostic write is rolled back before refusal"
    );
}

#[test]
fn query_cost_gate_over_ceiling_returns_structured_plan_context() {
    let (dispatcher, state) =
        query_cost_dispatcher(PlanCostFixture::RootWithPredicate(190_000), 50_000);
    let err = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true
            }),
        )
        .expect_err("cost above ceiling refuses");

    assert_eq!(err.error_class, ErrorClass::PolicyDenied);
    assert!(
        err.message.contains("estimated total_cost"),
        "message must name an estimate, not imply measured runtime: {err:?}"
    );
    let reason = err
        .structured_reason
        .as_ref()
        .expect("over-budget refusal carries structured reason");
    assert_eq!(reason.category, ReasonCategory::CostBudgetExceeded);
    let detail = reason
        .query_cost_refusal
        .as_ref()
        .expect("over-budget refusal carries cost details");
    assert_eq!(detail.estimated_cost, 190_000);
    assert_eq!(detail.max_query_cost, 50_000);
    assert_eq!(detail.plan_rows.len(), 2);
    assert_eq!(
        detail.plan_rows[1].operation.as_deref(),
        Some("TABLE ACCESS")
    );
    assert_eq!(detail.plan_rows[1].options.as_deref(), Some("FULL"));
    assert_eq!(detail.plan_rows[1].object_owner.as_deref(), Some("APP"));
    assert_eq!(detail.plan_rows[1].object_name.as_deref(), Some("ORDERS"));
    assert_eq!(
        detail.plan_rows[1].filter_predicates.as_deref(),
        Some("\"STATUS\"='<redacted>' AND \"AMOUNT\"><number>")
    );
    assert!(
        detail
            .predicate_hints
            .iter()
            .any(|hint| hint.contains("filter predicate")),
        "predicate hints should be derived from PLAN_TABLE predicates: {detail:?}"
    );
    let serialized = err.to_json().to_string();
    assert!(!serialized.contains("shipped-secret"), "{serialized}");
    assert!(!serialized.contains("12345"), "{serialized}");
    assert_eq!(state.explain_writes.load(Ordering::SeqCst), 1);
    assert_eq!(state.plan_cost_reads.load(Ordering::SeqCst), 1);
    assert_eq!(state.actual_reads.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
}

#[test]
fn query_cost_gate_allows_under_ceiling_then_selects() {
    let (dispatcher, state) = query_cost_dispatcher(PlanCostFixture::Root(Some(2)), 50_000);
    let out = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true
            }),
        )
        .expect("cost under ceiling proceeds");

    assert_eq!(out["row_count"], json!(1));
    assert_eq!(state.explain_writes.load(Ordering::SeqCst), 1);
    assert_eq!(state.plan_cost_reads.load(Ordering::SeqCst), 1);
    assert_eq!(state.actual_reads.load(Ordering::SeqCst), 1);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
}

#[test]
fn cumulative_query_cost_budget_refuses_at_limit_and_ignores_agent_reset_fields() {
    let (dispatcher, state, _state_root) =
        cumulative_query_cost_dispatcher(PlanCostFixture::Root(Some(2)), 2);
    let context = DispatchContext::default().with_principal_key("oauth:principal-a");

    let first = dispatcher
        .dispatch_with_context(
            "oracle_query",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true,
            }),
            context,
        )
        .expect("first query exhausts the principal budget");
    assert_eq!(first["row_count"], json!(1));
    assert_eq!(state.actual_reads.load(Ordering::SeqCst), 1);

    // Caller-supplied accounting controls are rejected before cost estimation.
    let spoofed = dispatcher
        .dispatch_with_context(
            "oracle_query",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true,
                "principal": "oauth:another-principal",
                "reset_budget": true,
            }),
            context,
        )
        .expect_err("forged reset fields are undeclared");
    assert_eq!(spoofed.error_class, ErrorClass::InvalidArguments);
    assert!(spoofed.message.contains("principal"), "{spoofed:?}");
    assert!(spoofed.message.contains("reset_budget"), "{spoofed:?}");
    assert_eq!(state.explain_writes.load(Ordering::SeqCst), 1);

    // The server-derived principal remains exhausted for a clean retry.
    let err = dispatcher
        .dispatch_with_context(
            "oracle_query",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true,
            }),
            context,
        )
        .expect_err("at-budget principal remains refused");

    assert_eq!(err.error_class, ErrorClass::PolicyDenied);
    assert!(
        err.message
            .contains("cumulative_query_cost_budget_exhausted"),
        "{err:?}"
    );
    assert_eq!(
        err.structured_reason
            .as_ref()
            .expect("budget refusal is typed")
            .category,
        ReasonCategory::CostBudgetExceeded
    );
    assert_eq!(
        state.actual_reads.load(Ordering::SeqCst),
        1,
        "an exhausted cumulative budget must refuse before target execution"
    );
    assert_eq!(state.explain_writes.load(Ordering::SeqCst), 2);
    assert_eq!(state.plan_cost_reads.load(Ordering::SeqCst), 2);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 2);
}

#[test]
fn cumulative_query_cost_budget_only_tightens_existing_query_refusals() {
    let (dispatcher, state, _state_root) =
        cumulative_query_cost_dispatcher(PlanCostFixture::Root(Some(190_000)), 250_000);
    let dispatcher = dispatcher.with_max_query_cost(Some(50_000));

    let ceiling_err = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true,
            }),
        )
        .expect_err("the per-statement ceiling still wins before cumulative admission");
    assert!(ceiling_err.message.contains("query_cost_exceeded"));
    assert_eq!(state.actual_reads.load(Ordering::SeqCst), 0);
    assert_eq!(state.explain_writes.load(Ordering::SeqCst), 1);

    let classifier_err = dispatcher
        .dispatch(
            "oracle_query",
            json!({
                "sql": "DELETE FROM app_orders",
                "allow_plan_table_write": true,
            }),
        )
        .expect_err("the read guard refusal precedes every cumulative-budget action");
    assert_eq!(classifier_err.error_class, ErrorClass::OperatingLevelTooLow);
    assert_eq!(
        state.explain_writes.load(Ordering::SeqCst),
        1,
        "a read-guard refusal never reaches the PLAN_TABLE budget estimate"
    );
    assert_eq!(state.actual_reads.load(Ordering::SeqCst), 0);
}

#[test]
fn query_cost_gate_observes_null_or_missing_cost_by_default() {
    for root in [PlanCostFixture::Root(None), PlanCostFixture::NoRoot] {
        let (dispatcher, state) = query_cost_dispatcher(root, 50_000);
        let out = dispatcher
            .dispatch(
                "oracle_query",
                json!({
                    "sql": "SELECT 1 FROM dual",
                    "allow_plan_table_write": true
                }),
            )
            .expect("default policy admits with an explicit unavailable-cost observation");

        assert_eq!(
            out["verification_observations"],
            json!(["cost_unavailable"])
        );
        assert_eq!(state.explain_writes.load(Ordering::SeqCst), 1);
        assert_eq!(state.plan_cost_reads.load(Ordering::SeqCst), 1);
        assert_eq!(state.actual_reads.load(Ordering::SeqCst), 1);
        assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn execute_timeout_override_is_restored_after_call() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );

    let out = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": "UPDATE employees SET name = name WHERE employee_id = 100",
                "timeout_seconds": 11
            }),
        )
        .expect("execute with timeout");
    assert_eq!(out["executed"], json!(true));
    assert_eq!(out["rolled_back"], json!(true));
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
    let timeouts = state.call_timeout_sets.lock().expect("timeout sets mutex");
    assert_eq!(timeouts.as_slice(), &[Some(Duration::from_secs(11)), None]);
}

#[test]
fn execute_can_capture_bounded_dbms_output() {
    let state = Arc::new(ExecState::default());
    *state.dbms_output.lock().expect("output mutex") = DbmsOutput {
        lines: vec!["first".to_owned(), "second".to_owned()],
        line_count: 2,
        char_count: 11,
        truncated: false,
    };
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );

    let out = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": "BEGIN SYS.DBMS_OUTPUT.PUT_LINE('first'); SYS.DBMS_OUTPUT.PUT_LINE('second'); END;",
                "dbms_output": true,
                "max_dbms_output_lines": 10,
                "max_dbms_output_chars": 100
            }),
        )
        .expect("execute with dbms output");

    assert_eq!(out["executed"], json!(true));
    assert_eq!(out["rolled_back"], json!(true));
    assert_eq!(out["dbms_output"]["enabled"], json!(true));
    assert_eq!(out["dbms_output"]["lines"], json!(["first", "second"]));
    assert_eq!(out["dbms_output"]["line_count"], json!(2));
    assert_eq!(out["dbms_output"]["char_count"], json!(11));
    assert_eq!(out["dbms_output"]["truncated"], json!(false));
    assert_eq!(out["dbms_output"]["max_lines"], json!(10));
    assert_eq!(out["dbms_output"]["max_chars"], json!(100));
    assert_eq!(state.dbms_output_enabled.load(Ordering::SeqCst), 1);
    assert_eq!(
        state
            .dbms_output_limits
            .lock()
            .expect("output limits mutex")
            .as_slice(),
        &[(10, 100)]
    );
}

#[test]
fn execute_dbms_output_limits_are_clamped() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );

    let out = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": "BEGIN SYS.DBMS_OUTPUT.PUT_LINE('x'); END;",
                "capture_dbms_output": true,
                "dbms_output_max_lines": 999999,
                "dbms_output_max_chars": 999999999
            }),
        )
        .expect("execute with clamped dbms output");

    assert_eq!(
        out["dbms_output"]["max_lines"],
        json!(MAX_DBMS_OUTPUT_MAX_LINES)
    );
    assert_eq!(
        out["dbms_output"]["max_chars"],
        json!(MAX_DBMS_OUTPUT_MAX_CHARS)
    );
    assert_eq!(
        state
            .dbms_output_limits
            .lock()
            .expect("output limits mutex")
            .as_slice(),
        &[(MAX_DBMS_OUTPUT_MAX_LINES, MAX_DBMS_OUTPUT_MAX_CHARS)]
    );
}

#[test]
fn execute_commit_requires_preview_confirmation_without_executing() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );

    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": "UPDATE employees SET name = name WHERE employee_id = 100",
                "commit": true
            }),
        )
        .expect_err("commit needs confirmation");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

#[test]
fn execute_commit_with_preview_confirmation_commits() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({ "sql": sql, "commit": true }))
        .expect("preview");
    let confirm = preview["execute_confirmation"]["confirm"]
        .as_str()
        .expect("confirm");

    let out = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirmation_token": confirm }),
        )
        .expect("execute commit");
    assert_eq!(out["committed"], json!(true));
    assert_eq!(out["rolled_back"], json!(false));
    assert_eq!(state.commits.load(Ordering::SeqCst), 1);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
}

#[test]
fn execute_commit_writes_intent_before_db_execute_and_resolves_after_commit() {
    let state = Arc::new(ExecState::default());
    let intents = write_intent_log("execute-before-db");
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(IntentObservingExecMock {
            state: state.clone(),
            intents: intents.clone(),
        }),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_write_intent_log(intents.clone());
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let confirm = preview_confirm(&dispatcher, sql);

    let out = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirm": confirm }),
        )
        .expect("execute commit");
    assert_eq!(out["committed"], json!(true));
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
    assert_eq!(state.commits.load(Ordering::SeqCst), 1);
    assert!(
        intents.unresolved().expect("intent snapshot").is_empty(),
        "successful commit resolves the durable intent"
    );
}

#[test]
fn write_intent_replay_error_is_runtime_state_required() {
    let err = write_intent_error_to_envelope(WriteIntentError::AlreadyResolved {
        intent_id: "intent-test".to_owned(),
        outcome: WriteIntentOutcome::Succeeded,
    });
    assert_eq!(err.error_class, ErrorClass::RuntimeStateRequired);
    assert!(
        err.message.contains("already resolved"),
        "message should expose the replay reason: {}",
        err.message
    );
    assert!(
        err.next_steps
            .iter()
            .any(|step| step.contains("do not replay this confirmation grant")),
        "next step should steer away from duplicate execution: {:?}",
        err.next_steps
    );
}

#[test]
fn execute_grant_is_lane_bound_and_not_consumed_by_wrong_lane() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let lane_a = DispatchContext::default()
        .with_http_session_id("sess-a")
        .with_principal_key("oauth:user-a")
        .with_lane_identity("lane-a", 1);
    let lane_b = DispatchContext::default()
        .with_http_session_id("sess-a")
        .with_principal_key("oauth:user-a")
        .with_lane_identity("lane-b", 1);
    let preview = dispatcher
        .dispatch_with_context(
            "oracle_preview_sql",
            json!({ "sql": sql, "commit": true }),
            lane_a,
        )
        .expect("preview on lane a");
    let confirm = preview["execute_confirmation"]["confirm"]
        .as_str()
        .expect("grant")
        .to_owned();

    let err = dispatcher
        .dispatch_with_context(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirm": confirm.clone() }),
            lane_b,
        )
        .expect_err("lane b cannot consume lane a grant");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);

    let out = dispatcher
        .dispatch_with_context(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirm": confirm }),
            lane_a,
        )
        .expect("lane a still consumes the grant");
    assert_eq!(out["committed"], json!(true));
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
}

#[test]
fn execute_grant_is_invalid_after_session_level_generation_change() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let stale_confirm = preview_confirm(&dispatcher, sql);

    dispatcher
        .dispatch("oracle_set_session_level", json!({ "action": "drop" }))
        .expect("drop to read-only");
    let preview = dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60 }),
        )
        .expect("preview re-elevation");
    let level_confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("level confirmation");
    dispatcher
        .dispatch(
            "oracle_set_session_level",
            json!({ "level": "READ_WRITE", "ttl_seconds": 60, "execute": true, "confirm": level_confirm }),
        )
        .expect("re-elevate to read/write");

    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirm": stale_confirm }),
        )
        .expect_err("old grant was minted for an earlier generation");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
}

#[test]
fn execute_commit_in_doubt_audits_and_quarantines_dispatcher() {
    use oraclemcp_audit::{AuditError, AuditRecord, AuditSink, MemoryAuditSink, SigningKey};

    struct SharedSink(Arc<MemoryAuditSink>);
    impl AuditSink for SharedSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
        }

        fn append_with_verdict_certificate(
            &self,
            record: &AuditRecord,
            certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
        ) -> Result<(), AuditError> {
            self.0.append_with_verdict_certificate(record, certificate)
        }

        fn flush(&self) -> Result<(), AuditError> {
            self.0.flush()
        }
    }

    let state = Arc::new(ExecState::default());
    let sink = Arc::new(MemoryAuditSink::new());
    let auditor = Arc::new(oraclemcp_audit::Auditor::new(
        Box::new(SharedSink(sink.clone())),
        SigningKey::new("test-key", b"commit-in-doubt-test-key-1234567".to_vec())
            .expect("valid test key"),
    ));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(CommitInDoubtMock {
            state: state.clone(),
        }),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_auditor(auditor);
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let confirm = preview_confirm(&dispatcher, sql);

    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirmation_token": confirm }),
        )
        .expect_err("lost commit response is in doubt");
    assert_eq!(err.error_class, ErrorClass::ConnectionFailed);
    assert!(err.message.contains("commit_in_doubt"), "{}", err.message);
    assert_eq!(state.commits.load(Ordering::SeqCst), 1);
    assert_eq!(
        state.rollbacks.load(Ordering::SeqCst),
        0,
        "commit-in-doubt must not pretend rollback resolved the outcome"
    );

    let all_records = sink.records();
    assert_eq!(
        all_records
            .iter()
            .filter(|record| record.tool == "impact_probe")
            .count(),
        4
    );
    let records = all_records
        .into_iter()
        .filter(|record| record.tool != "impact_probe")
        .collect::<Vec<_>>();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0].outcome, AuditOutcome::Pending);
    assert_eq!(records[1].outcome, AuditOutcome::CommitInDoubt);

    let later = dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect_err("quarantined dispatcher refuses later calls");
    assert_eq!(later.error_class, ErrorClass::RuntimeStateRequired);
    assert!(later.message.contains("quarantined"), "{}", later.message);
}

#[test]
fn execute_commit_in_doubt_leaves_durable_intent_unresolved() {
    let state = Arc::new(ExecState::default());
    let intents = write_intent_log("commit-in-doubt");
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(CommitInDoubtMock {
            state: state.clone(),
        }),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_write_intent_log(intents.clone());
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let confirm = preview_confirm(&dispatcher, sql);

    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirm": confirm }),
        )
        .expect_err("commit response loss is in doubt");
    assert_eq!(err.error_class, ErrorClass::ConnectionFailed);
    assert_eq!(state.commits.load(Ordering::SeqCst), 1);

    let unresolved = intents.unresolved().expect("intent snapshot");
    assert_eq!(unresolved.len(), 1);
    assert_eq!(unresolved[0].tool, "oracle_execute");
    assert_eq!(unresolved[0].subject, "process:stdio");
}

#[test]
fn execute_approved_token_only_rolls_back_by_default_and_replays_token_once() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let preview = dispatcher
        .dispatch("preview_sql", json!({ "sql": sql }))
        .expect("preview stores token");
    let token = preview["execute_confirmation"]["confirm"]
        .as_str()
        .expect("token");

    let out = dispatcher
        .dispatch("execute_approved", json!({ "token": token }))
        .expect("execute approved");
    assert_eq!(out["committed"], json!(false));
    assert_eq!(out["rolled_back"], json!(true));
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);

    let err = dispatcher
        .dispatch("execute_approved", json!({ "token": token }))
        .expect_err("token is one shot");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 1);
}

#[test]
fn execute_approved_explicit_commit_token_race_allows_exactly_one_success() {
    let state = Arc::new(ExecState::default());
    let dispatcher = Arc::new(OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    ));
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let preview = dispatcher
        .dispatch("preview_sql", json!({ "sql": sql, "commit": true }))
        .expect("preview stores one-shot token");
    let token = preview["execute_confirmation"]["confirm"]
        .as_str()
        .expect("token")
        .to_owned();
    let barrier = Arc::new(Barrier::new(3));
    let results = Arc::new(Mutex::new(Vec::new()));

    std::thread::scope(|scope| {
        for _ in 0..2 {
            let dispatcher = dispatcher.clone();
            let barrier = barrier.clone();
            let results = results.clone();
            let token = token.clone();
            scope.spawn(move || {
                barrier.wait();
                let result = dispatcher
                    .dispatch(
                        "execute_approved",
                        json!({ "token": token, "commit": true }),
                    )
                    .map(|value| value["committed"] == json!(true))
                    .map_err(|err| err.error_class);
                results.lock().expect("results mutex").push(result);
            });
        }
        barrier.wait();
    });

    let results = results.lock().expect("results mutex");
    let successes = results
        .iter()
        .filter(|result| matches!(result, Ok(true)))
        .count();
    let one_shot_refusals = results
        .iter()
        .filter(|result| matches!(result, Err(ErrorClass::ChallengeRequired)))
        .count();
    assert_eq!(successes, 1, "exactly one racing region may redeem token");
    assert_eq!(
        one_shot_refusals, 1,
        "the losing region must get a structured one-shot refusal"
    );
    assert_eq!(
        state.commits.load(Ordering::SeqCst),
        1,
        "only the winning region commits"
    );
    assert_eq!(
        state.executed.lock().expect("exec mutex").len(),
        1,
        "only the winning region reaches the database"
    );
}

#[test]
fn execute_approved_with_sql_rolls_back_by_default() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let token = preview_confirm(&dispatcher, sql);

    let out = dispatcher
        .dispatch("execute_approved", json!({ "sql": sql, "token": token }))
        .expect("execute approved with sql");
    assert_eq!(out["committed"], json!(false));
    assert_eq!(out["rolled_back"], json!(true));
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
}

#[test]
fn execute_approved_ddl_requires_explicit_commit_without_executing() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );
    let sql = "CREATE TABLE app_smoke_execute_approved (id NUMBER)";
    let token = preview_confirm(&dispatcher, sql);

    let err = dispatcher
        .dispatch("execute_approved", json!({ "token": token }))
        .expect_err("DDL cannot use the rollback default");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);
    assert!(state.executed.lock().expect("exec mutex").is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

#[test]
fn execute_approved_rejects_file_output_without_executing() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
    let token = "unused-before-save-output-validation";

    let err = dispatcher
        .dispatch(
            "execute_approved",
            json!({ "sql": sql, "token": token, "save_output": "out.json" }),
        )
        .expect_err("file output is not generic core behavior");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
}

#[test]
fn execute_rejects_write_below_current_level_without_executing() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
    );

    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "UPDATE employees SET name = name WHERE employee_id = 100" }),
        )
        .expect_err("write needs elevated/default read-write level");
    assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
}

#[test]
fn execute_requires_commit_confirmation_for_ddl_without_executing() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let err = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "CREATE TABLE app_smoke_execute (id NUMBER)" }),
        )
        .expect_err("ddl cannot rollback-preview");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
}

#[test]
fn parsed_and_unparsed_ddl_admin_floors_refuse_read_write_before_database_io() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    );

    for (sql, required_level) in [
        ("COMMENT ON TABLE app.t IS 'x'", "DDL"),
        ("ANALYZE TABLE app.t COMPUTE STATISTICS", "DDL"),
        ("CREATE SEQUENCE app.s START WITH 1", "DDL"),
        ("ALTER INDEX app.i REBUILD", "DDL"),
        ("CREATE PROFILE prof LIMIT SESSIONS_PER_USER 1", "ADMIN"),
        ("DROP PROFILE prof CASCADE", "ADMIN"),
        (
            "CREATE SCHEMA AUTHORIZATION app GRANT SELECT ON app.t TO reader",
            "ADMIN",
        ),
        ("DROP DATABASE", "ADMIN"),
        (
            "DROP PLUGGABLE DATABASE apppdb INCLUDING DATAFILES",
            "ADMIN",
        ),
    ] {
        let preview = dispatcher
            .dispatch("oracle_preview_sql", json!({ "sql": sql }))
            .expect("a level-gated preview remains inspectable");
        assert_eq!(preview["required_level"], json!(required_level), "{sql:?}");
        assert_ne!(preview["gate_decision"], json!("allow"), "{sql:?}");
        assert!(preview["execute_confirmation"].is_null(), "{sql:?}");

        let err = dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": sql, "commit": true, "confirm": "irrelevant" }),
            )
            .expect_err("READ_WRITE must not authorize DDL/Admin");
        assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow, "{sql:?}");
    }

    assert!(state.executed.lock().expect("exec mutex").is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn compile_object_preview_is_default_and_does_not_execute() {
    assert_engine_free_compile_counterpart(&[(
        "oracle_compile_object",
        json!({"object_type":"PACKAGE","name":"EMP_API"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn compile_object_preview_is_default_and_does_not_execute() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let preview = dispatcher
        .dispatch(
            "oracle_compile_object",
            json!({
                "object_type": "PACKAGE_BODY",
                "owner": "APP",
                "name": "EMP_API",
                "plscope": true,
                "enable_warnings": true
            }),
        )
        .expect("compile preview");
    assert_eq!(preview["compiled"], json!(false));
    assert_eq!(preview["preview"], json!(true));
    assert_eq!(preview["warnings"], json!(true));
    assert_eq!(preview["required_level"], json!("DDL"));
    assert_eq!(preview["gate_decision"], json!("allow"));
    assert_eq!(preview["statements"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        preview["statements"][0],
        json!(
            "ALTER PACKAGE APP.EMP_API COMPILE BODY PLSQL_WARNINGS = 'ENABLE:ALL' PLSCOPE_SETTINGS = 'IDENTIFIERS:ALL, STATEMENTS:ALL' REUSE SETTINGS"
        )
    );
    assert!(
        !preview["statements"][0]
            .as_str()
            .expect("compile statement")
            .contains("ALTER SESSION")
    );
    assert_eq!(
        preview["confirmation"]["tool"],
        json!("oracle_compile_object")
    );
    assert_eq!(preview["next_actions"][0]["intent"], json!("compile"));
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
}

#[test]
fn compile_object_requires_ddl_level_without_executing() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );

    let err = dispatcher
        .dispatch(
            "oracle_compile_object",
            json!({
                "object_type": "PACKAGE",
                "name": "EMP_API",
                "execute": true,
                "confirm": "bad"
            }),
        )
        .expect_err("read/write is not enough for compile");
    assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
}

#[test]
fn compile_view_rejects_plsql_only_options_before_execute() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let err = dispatcher
        .dispatch(
            "oracle_compile_object",
            json!({
                "object_type": "VIEW",
                "owner": "APP",
                "name": "EMP_V",
                "warnings": true
            }),
        )
        .expect_err("PL/SQL compiler options do not apply to views");

    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert!(err.message.contains("not VIEW"));
    assert!(state.executed.lock().expect("exec mutex").is_empty());
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn compile_object_execute_requires_preview_confirmation() {
    assert_engine_free_compile_counterpart(&[(
        "oracle_compile_object",
        json!({"object_type":"PACKAGE","name":"EMP_API"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn compile_object_execute_requires_preview_confirmation() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let err = dispatcher
        .dispatch(
            "compile_object",
            json!({
                "object_type": "PACKAGE",
                "object_name": "EMP_API",
                "execute": true
            }),
        )
        .expect_err("confirmation required");
    assert_eq!(err.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.executed.lock().expect("exec mutex").len(), 0);
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn compile_object_execute_runs_statements_and_returns_compile_errors() {
    assert_engine_free_compile_counterpart(&[(
        "oracle_compile_object",
        json!({"object_type":"PACKAGE","name":"EMP_API"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn compile_object_execute_runs_statements_and_returns_compile_errors() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );
    let preview = dispatcher
        .dispatch(
            "oracle_compile_object",
            json!({ "object_type": "PACKAGE", "name": "EMP_API" }),
        )
        .expect("preview");
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm");

    let before_generation = catalog_generation(&dispatcher);
    let out = dispatcher
        .dispatch(
            "oracle_compile_object",
            json!({
                "object_type": "PACKAGE",
                "name": "EMP_API",
                "execute": true,
                "confirmation_token": confirm
            }),
        )
        .expect("compile executes");
    assert_eq!(catalog_generation(&dispatcher), before_generation + 1);
    assert_eq!(out["compiled"], json!(true));
    assert_eq!(out["object_type"], json!("PACKAGE"));
    assert_eq!(
        out["statements_executed"][0],
        json!("ALTER PACKAGE APP.EMP_API COMPILE")
    );
    assert!(out["errors"].is_array());
    let executed = state.executed.lock().expect("exec mutex");
    assert_eq!(executed.len(), 1);
    assert_eq!(executed[0].0, "ALTER PACKAGE APP.EMP_API COMPILE");
}

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn compile_with_warnings_enables_warnings_and_counts_diagnostics() {
    assert_engine_free_compile_counterpart(&[(
        "compile_with_warnings",
        json!({"object_type":"PACKAGE","object_name":"EMP_API"}),
    )]);
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn compile_with_warnings_enables_warnings_and_counts_diagnostics() {
    let state = Arc::new(ExecState::default());
    state
        .diagnostics
        .lock()
        .expect("diagnostics mutex")
        .extend([
            diagnostic_row("ERROR", "PLS-00103: encountered symbol"),
            diagnostic_row("WARNING", "PLW-06009: procedure may be removed"),
        ]);
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let preview = dispatcher
        .dispatch(
            "compile_with_warnings",
            json!({ "object_type": "PACKAGE", "object_name": "EMP_API" }),
        )
        .expect("compile-with-warnings preview");
    assert_eq!(preview["warnings"], json!(true));
    assert_eq!(preview["statements"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        preview["statements"][0],
        json!("ALTER PACKAGE APP.EMP_API COMPILE PLSQL_WARNINGS = 'ENABLE:ALL' REUSE SETTINGS")
    );
    assert_eq!(
        preview["confirmation"]["tool"],
        json!("compile_with_warnings")
    );
    let confirm = preview["confirmation"]["confirm"]
        .as_str()
        .expect("confirm");

    let out = dispatcher
        .dispatch(
            "compile_with_warnings",
            json!({
                "object_type": "PACKAGE",
                "object_name": "EMP_API",
                "execute": true,
                "token": confirm
            }),
        )
        .expect("compile with warnings executes");
    assert_eq!(out["compiled"], json!(true));
    assert_eq!(out["warnings"], json!(true));
    assert_eq!(out["diagnostic_count"], json!(2));
    assert_eq!(out["error_count"], json!(1));
    assert_eq!(out["warning_count"], json!(1));

    let executed = state.executed.lock().expect("exec mutex");
    assert_eq!(executed.len(), 1);
    assert_eq!(
        executed[0].0,
        "ALTER PACKAGE APP.EMP_API COMPILE PLSQL_WARNINGS = 'ENABLE:ALL' REUSE SETTINGS"
    );
}

#[test]
fn explain_plan_refuses_a_non_read_only_statement() {
    let dispatcher = OracleDispatcher::new(Box::new(NoExecMock));
    let err = dispatcher
        .dispatch(
            "oracle_explain_plan",
            json!({ "sql": "DELETE FROM hr.employees" }),
        )
        .expect_err("explain of a write is refused fail-closed");
    assert!(matches!(
        err.error_class,
        ErrorClass::OperatingLevelTooLow | ErrorClass::ForbiddenStatement
    ));
}

#[test]
fn explain_plan_refuses_plan_table_write_by_default_before_db() {
    let dispatcher = OracleDispatcher::new(Box::new(NoExecMock));
    let err = dispatcher
        .dispatch(
            "oracle_explain_plan",
            json!({ "sql": "SELECT 1 FROM dual" }),
        )
        .expect_err("PLAN_TABLE write needs explicit opt-in");
    assert_eq!(err.error_class, ErrorClass::PolicyDenied);
    assert!(err.message.contains("PLAN_TABLE"));
    assert!(
        err.next_steps
            .iter()
            .any(|step| step.contains("allow_plan_table_write=true"))
    );
}

#[test]
fn explain_plan_refuses_read_only_standby_before_db() {
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(NoExecMock),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let err = dispatcher
        .dispatch(
            "oracle_explain_plan",
            json!({
                "sql": "SELECT 1 FROM dual",
                "read_only_standby": true,
                "allow_plan_table_write": true
            }),
        )
        .expect_err("read-only standby must refuse PLAN_TABLE writes");
    assert_eq!(err.error_class, ErrorClass::PolicyDenied);
    assert!(err.message.contains("read-only standby"));
}

#[test]
fn explain_plan_requires_read_write_session_when_allowed() {
    let dispatcher = OracleDispatcher::new(Box::new(NoExecMock));
    let err = dispatcher
        .dispatch(
            "oracle_explain_plan",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true
            }),
        )
        .expect_err("explicit PLAN_TABLE write still needs READ_WRITE");
    assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow);
    assert!(err.message.contains("READ_WRITE"));
}

#[test]
fn explain_plan_executes_only_with_read_write_and_explicit_allow() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );

    let out = dispatcher
        .dispatch(
            "oracle_explain_plan",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true
            }),
        )
        .expect("READ_WRITE + explicit diagnostic write runs explain plan");
    assert_eq!(out["diagnostic_write"]["statement"], json!("EXPLAIN PLAN"));
    assert_eq!(out["diagnostic_write"]["writes"], json!("PLAN_TABLE"));
    assert_eq!(
        out["diagnostic_write"]["savepoint"],
        json!("OMCP_EXPLAIN_PLAN")
    );
    assert_eq!(
        out["diagnostic_write"]["required_level"],
        json!("READ_WRITE")
    );
    assert_eq!(out["diagnostic_write"]["explicitly_allowed"], json!(true));
    assert_eq!(out["diagnostic_write"]["rolled_back"], json!(true));
    let statement_id = out["diagnostic_write"]["statement_id"]
        .as_str()
        .expect("generated plan statement id");
    assert_eq!(statement_id.len(), 29);
    assert!(statement_id.starts_with("OMCP_"));
    assert!(
        statement_id[5..]
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
    );
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);

    let executed = state.executed.lock().expect("exec mutex");
    assert_eq!(executed.len(), 3);
    assert_eq!(executed[0].0, "SAVEPOINT OMCP_EXPLAIN_PLAN");
    assert!(
        executed[1]
            .0
            .starts_with("EXPLAIN PLAN SET STATEMENT_ID = 'OMCP_")
    );
    assert!(
        executed[1]
            .0
            .ends_with(" INTO SYS.PLAN_TABLE$ FOR SELECT 1 FROM dual")
    );
    assert!(executed[1].1.is_empty());
    assert_eq!(executed[2].0, "ROLLBACK TO SAVEPOINT OMCP_EXPLAIN_PLAN");
}

#[test]
fn explain_plan_audit_binds_savepoint_and_rollback_transcript() {
    use oraclemcp_audit::{AuditError, AuditOutcome, AuditRecord, AuditSink, MemoryAuditSink};

    struct SharedSink(Arc<MemoryAuditSink>);
    impl AuditSink for SharedSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
        }

        fn append_with_verdict_certificate(
            &self,
            record: &AuditRecord,
            certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
        ) -> Result<(), AuditError> {
            self.0.append_with_verdict_certificate(record, certificate)
        }

        fn flush(&self) -> Result<(), AuditError> {
            self.0.flush()
        }
    }

    let state = Arc::new(ExecState::default());
    let sink = Arc::new(MemoryAuditSink::new());
    let auditor = Arc::new(oraclemcp_audit::Auditor::new(
        Box::new(SharedSink(Arc::clone(&sink))),
        oraclemcp_audit::SigningKey::new(
            "explain-savepoint-test",
            b"explain-savepoint-audit-test-key-123".to_vec(),
        )
        .expect("valid signing key"),
    ));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state)),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_auditor(auditor);

    let out = dispatcher
        .dispatch(
            "oracle_explain_plan",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true
            }),
        )
        .expect("READ_WRITE + explicit diagnostic write runs explain plan");
    let statement_id = out["diagnostic_write"]["statement_id"]
        .as_str()
        .expect("generated plan statement id");
    let transcript = format!(
        "SAVEPOINT OMCP_EXPLAIN_PLAN; EXPLAIN PLAN SET STATEMENT_ID = '{statement_id}' INTO SYS.PLAN_TABLE$ FOR SELECT 1 FROM dual; ROLLBACK TO SAVEPOINT OMCP_EXPLAIN_PLAN"
    );
    let records = sink.records();
    assert_eq!(records.len(), 2, "pending and terminal audit records");
    assert!(records.iter().all(|record| {
        record.tool == "oracle_explain_plan"
            && record.decision == oraclemcp_audit::AuditDecision::Allowed
            && record.sql_sha256 == oraclemcp_audit::sha256_hex(transcript.as_bytes())
    }));
    assert_eq!(records[0].outcome, AuditOutcome::Pending);
    assert_eq!(records[1].outcome, AuditOutcome::RolledBack);
}

#[test]
fn explain_always_rolls_back_to_savepoint_on_error() {
    let state = Arc::new(ExecState::default());
    state.explain_display_error.store(true, Ordering::SeqCst);
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let err = dispatcher
        .dispatch(
            "oracle_explain_plan",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true
            }),
        )
        .expect_err("a display error must be returned after rollback to the EXPLAIN savepoint");
    assert!(err.message.contains("ORA-00942"));
    let executed = state.executed.lock().expect("exec mutex");
    assert_eq!(executed.len(), 3);
    assert_eq!(executed[0].0, "SAVEPOINT OMCP_EXPLAIN_PLAN");
    assert!(
        executed[1]
            .0
            .starts_with("EXPLAIN PLAN SET STATEMENT_ID = 'OMCP_")
    );
    assert_eq!(executed[2].0, "ROLLBACK TO SAVEPOINT OMCP_EXPLAIN_PLAN");
}

#[test]
fn explain_read_only_transaction_error_is_typed_and_keeps_backstop_armed() {
    let state = Arc::new(ExecState::default());
    state
        .explain_read_only_transaction_error
        .store(true, Ordering::SeqCst);
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(state.clone())),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let err = dispatcher
        .dispatch(
            "oracle_explain_plan",
            json!({
                "sql": "SELECT 1 FROM dual",
                "allow_plan_table_write": true
            }),
        )
        .expect_err("ORA-01456 must become typed unavailable");
    assert_eq!(err.error_class, ErrorClass::RuntimeStateRequired);
    assert_eq!(
        err.structured_reason
            .as_ref()
            .and_then(|reason| reason.offending_construct.as_deref()),
        Some("read_only_txn")
    );
    let executed = state.executed.lock().expect("exec mutex");
    assert_eq!(executed.len(), 3);
    assert_eq!(executed[0].0, "SAVEPOINT OMCP_EXPLAIN_PLAN");
    assert!(
        executed[1]
            .0
            .starts_with("EXPLAIN PLAN SET STATEMENT_ID = 'OMCP_")
    );
    assert_eq!(executed[2].0, "ROLLBACK TO SAVEPOINT OMCP_EXPLAIN_PLAN");
}

#[test]
fn multi_statement_batch_with_a_write_is_refused() {
    // A `;`-joined batch carrying a DROP is refused fail-closed (its danger
    // is the max over statements; a desynced batch would be ForbiddenStatement).
    let dispatcher = OracleDispatcher::new(Box::new(NoExecMock));
    let err = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT 1 FROM dual; DROP TABLE hr.employees" }),
        )
        .expect_err("a multi-statement batch containing a write is refused");
    assert!(matches!(
        err.error_class,
        ErrorClass::ForbiddenStatement | ErrorClass::OperatingLevelTooLow
    ));
}

#[test]
fn cancelled_query_never_reaches_database() {
    let dispatcher = OracleDispatcher::new(Box::new(NoExecMock));
    run_with_current_cx(|cx| {
        cx.set_cancel_requested(true);
        let err = dispatcher
            .dispatch_with_cx(cx, "oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect_err("cancelled context must stop before DB query");
        assert_eq!(err.error_class, ErrorClass::Timeout);
    });
}

#[test]
fn edition_preflight_cancellation_while_waiting_for_state_stays_timeout() {
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    runtime.block_on(async {
        let cx = Cx::current().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = OracleDispatcher::new(Box::new(ZeroCallOracleConnection {
            calls: calls.clone(),
        }));
        let held = dispatcher.state.lock(&cx).await.unwrap();
        let recorded = std::cell::Cell::new(false);
        let mut pending = Box::pin(dispatcher.dispatch_with_cx_inner_core(
            &cx,
            DispatchContext::default(),
            "oracle_query",
            json!({"sql":"SELECT 1 FROM dual"}),
            &recorded,
            PreviewAdmission::Settled,
        ));
        std::future::poll_fn(|task| {
            assert!(
                pending.as_mut().poll(task).is_pending(),
                "request must wait for the held lane state"
            );
            std::task::Poll::Ready(())
        })
        .await;
        cx.set_cancel_requested(true);
        let error = pending
            .await
            .expect_err("queued cancellation must remain typed");
        assert_eq!(error.error_class, ErrorClass::Timeout);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "cancelled preflight reached Oracle"
        );
        drop(held);
    });
}

#[test]
fn cancellation_after_mutating_execute_rolls_back_dirty_session() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(CancelAfterExecuteMock {
            state: state.clone(),
        }),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let sql = "UPDATE employees SET salary = salary WHERE employee_id = 100";
    let confirm = preview_confirm(&dispatcher, sql);

    run_with_current_cx(|cx| {
        let err = dispatcher
            .dispatch_with_cx(
                cx,
                "oracle_execute",
                json!({
                    "sql": sql,
                    "commit": true,
                    "confirm": confirm
                }),
            )
            .expect_err("post-execute cancellation must be surfaced");
        assert_eq!(err.error_class, ErrorClass::Timeout);
    });

    assert_eq!(
        state.executed.lock().expect("exec mutex").len(),
        1,
        "the mock simulates an Oracle-side execute before cancellation"
    );
    assert_eq!(
        state.rollbacks.load(Ordering::SeqCst),
        1,
        "dirty session must be rolled back after cancellation"
    );
    assert_eq!(
        state.commits.load(Ordering::SeqCst),
        0,
        "cancelled dirty session must not commit"
    );
}

/// Read-only gate refusal-shape tests (K7 parameterization hint, the
/// paren-less qualified-callable guard, and K8 structured reasons) live in
/// `tests/gate_refusal_reasons.rs` after the C6 split (bead `oraclemcp-z3oit`).
mod gate_refusal_reasons;

mod guard_bypass_corpus;
mod guard_metamorphic;

/// A8: the hash-chained, keyed-MAC auditor is wired into the SERVED dispatch
/// path (not just the standalone `oracle_query_execute` helper). These prove the
/// wiring end to end: writes/DDL and escalations are chained; pure reads are not.
mod audit_wiring;

mod write_authorization;

mod fga_evidence_r36;
mod patch_source_owner;
mod read_path_registry;

#[path = "tests/action_envelope.rs"]
mod action_envelope;
mod request_grant;

/// Build a dispatcher whose active `dev` profile carries an explicit Oracle
/// Diagnostics Pack license attestation, so the AWR-backed historical
/// `oracle_top_queries` / `oracle_plan_timeline` paths are admitted instead of
/// refused. This is the licensed counterpart to the profile-free standalone
/// constructors, whose leases carry no attestation.
fn licensed_diagnostics_dispatcher(
    conn: Box<dyn OracleConnection>,
    level: SessionLevelState,
) -> OracleDispatcher {
    let config = OracleMcpConfig::from_toml_str(
        r#"
        [[profiles]]
        name = "dev"
        connect_string = "dev:1521/svc"
        diagnostics_pack_licensed = true
        "#,
    )
    .expect("licensed diagnostics profile config");
    let drain = ProfileDrainState::from_config(config);
    OracleDispatcher::new_with_profile_level(conn, Some("dev".to_owned()), level)
        .with_profile_drain_state(drain)
}

/// C8: `oracle_top_queries` surfaces the existing awr.rs builder as a served,
/// read-only tool. The free live cursor cache (V$SQLSTATS) is the default; the
/// licensed AWR path is opt-in and gated (proven in awr.rs unit tests).
mod top_queries {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct CancelledLicenseProbeMock {
        queries: Arc<AtomicUsize>,
    }

    struct MissingHistoricalCatalogMock {
        queries: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for MissingHistoricalCatalogMock {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }

        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo {
                current_schema: Some("APP".to_owned()),
                ..Default::default()
            })
        }

        async fn query_rows(
            &self,
            _cx: &Cx,
            sql: &str,
            _binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            self.queries
                .lock()
                .expect("historical probe query log")
                .push(sql.to_owned());
            Err(DbError::Query(
                "ORA-00942: table or view does not exist".to_owned(),
            ))
        }

        async fn execute(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            Ok(0)
        }

        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for CancelledLicenseProbeMock {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }

        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo {
                current_schema: Some("APP".to_owned()),
                ..Default::default()
            })
        }

        async fn query_rows(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            self.queries.fetch_add(1, Ordering::SeqCst);
            Err(DbError::Cancelled(
                "injected Diagnostics Pack probe cancellation".to_owned(),
            ))
        }

        async fn execute(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            Ok(0)
        }

        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
    }

    fn dispatcher() -> OracleDispatcher {
        OracleDispatcher::new_switchable(
            Box::new(OneRowMock),
            Some("dev".to_owned()),
            read_write_level(),
            Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        )
    }

    #[test]
    fn live_source_is_the_default_and_returns_ranked_rows() {
        let out = dispatcher()
            .dispatch("oracle_top_queries", json!({ "metric": "cpu", "top_n": 3 }))
            .expect("top_queries dispatches");
        // Free live cursor cache, no Diagnostics Pack needed.
        assert_eq!(out["source"], json!("live_cursor"));
        assert_eq!(out["metric"], json!("cpu"));
        assert!(out["rows"].is_array(), "returns ranked rows");
    }

    #[test]
    fn unknown_metric_is_rejected_with_a_clear_error() {
        let err = dispatcher()
            .dispatch("oracle_top_queries", json!({ "metric": "bogus" }))
            .expect_err("unknown metric is rejected");
        assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    }

    #[test]
    fn five_pct_of_total_mode_is_accepted_on_the_live_source() {
        let out = dispatcher()
            .dispatch("oracle_top_queries", json!({ "min_pct_of_total": 5 }))
            .expect("5%-of-total dispatches");
        assert_eq!(out["source"], json!("live_cursor"));
        assert!(out["rows"].is_array());
    }

    #[test]
    fn historical_request_without_license_refuses_before_any_database_io() {
        let queries = Arc::new(AtomicUsize::new(0));
        let dispatcher = OracleDispatcher::new_with_profile(
            Box::new(CancelledLicenseProbeMock {
                queries: Arc::clone(&queries),
            }),
            Some("dev".to_owned()),
        );

        let error = dispatcher
            .dispatch("oracle_top_queries", json!({ "historical": true }))
            .expect_err("unattested historical request must be refused");
        assert_eq!(error.error_class, ErrorClass::PolicyDenied);
        assert_eq!(
            queries.load(Ordering::SeqCst),
            0,
            "license refusal must precede even the activation probe"
        );
    }

    #[test]
    fn uncertain_historical_probe_stops_fallback_and_quarantines_pinned_session() {
        let queries = Arc::new(AtomicUsize::new(0));
        let dispatcher = licensed_diagnostics_dispatcher(
            Box::new(CancelledLicenseProbeMock {
                queries: Arc::clone(&queries),
            }),
            default_read_only_level(),
        );

        let error = dispatcher
            .dispatch("oracle_top_queries", json!({ "historical": true }))
            .expect_err("uncertain license probe must stop source resolution");
        assert_eq!(error.error_class, ErrorClass::Timeout);
        assert_eq!(
            queries.load(Ordering::SeqCst),
            1,
            "Statspack must not be probed after connection uncertainty"
        );
        assert_eq!(
            dispatcher
                .connection_quarantine()
                .expect("quarantine lock")
                .expect("uncertain pinned probe quarantines")
                .outcome,
            AuditOutcome::UnknownDiscarded
        );

        let retry = dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect_err("quarantined pinned session cannot be reused");
        assert_eq!(retry.error_class, ErrorClass::RuntimeStateRequired);
        assert_eq!(queries.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn guarded_ora_00942_historical_probes_degrade_without_internal_error() {
        let queries = Arc::new(Mutex::new(Vec::new()));
        let dispatcher = licensed_diagnostics_dispatcher(
            Box::new(MissingHistoricalCatalogMock {
                queries: Arc::clone(&queries),
            }),
            default_read_only_level(),
        );

        let error = dispatcher
            .dispatch("oracle_top_queries", json!({ "historical": true }))
            .expect_err("missing licensed and Statspack catalogs report unavailable history");

        assert_eq!(error.error_class, ErrorClass::PolicyDenied, "{error:?}");
        let queries = queries.lock().expect("historical probe query log");
        assert_eq!(queries.len(), 2, "both guarded probes should degrade");
        assert!(queries[0].to_ascii_lowercase().contains("sys.v_$parameter"));
        assert!(
            queries[1]
                .to_ascii_lowercase()
                .contains("perfstat.stats$snapshot")
        );
    }
}

/// A4: the plan time-machine is a served read-only tool. The database helper
/// owns the license probe; this layer pins its JSON delivery contract.
mod plan_timeline {
    use super::*;

    struct PlanTimelineMock;

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for PlanTimelineMock {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }

        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo {
                current_schema: Some("APP".to_owned()),
                ..Default::default()
            })
        }

        async fn query_rows(
            &self,
            _cx: &Cx,
            sql: &str,
            _binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            let normalized = sql.to_ascii_lowercase();
            if normalized.contains("from sys.v_$parameter") {
                return Ok(vec![OracleRow {
                    columns: vec![(
                        "VALUE".to_owned(),
                        OracleCell::new("VARCHAR2", Some("DIAGNOSTIC+TUNING".to_owned())),
                    )],
                }]);
            }
            if normalized.contains("from sys.dba_hist_sqlstat") {
                return Ok(vec![OracleRow {
                    columns: vec![
                        (
                            "SNAPSHOT_ID".to_owned(),
                            OracleCell::new("NUMBER", Some("42".to_owned())),
                        ),
                        (
                            "INSTANCE_NUMBER".to_owned(),
                            OracleCell::new("NUMBER", Some("1".to_owned())),
                        ),
                        (
                            "SNAPSHOT_BEGIN_TIME".to_owned(),
                            OracleCell::new(
                                "VARCHAR2",
                                Some("2026-07-13T10:00:00.000000".to_owned()),
                            ),
                        ),
                        (
                            "SNAPSHOT_END_TIME".to_owned(),
                            OracleCell::new(
                                "VARCHAR2",
                                Some("2026-07-13T11:00:00.000000".to_owned()),
                            ),
                        ),
                        (
                            "PLAN_HASH_VALUE".to_owned(),
                            OracleCell::new("NUMBER", Some("7654321".to_owned())),
                        ),
                        (
                            "OPTIMIZER_COST".to_owned(),
                            OracleCell::new("NUMBER", Some("19".to_owned())),
                        ),
                    ],
                }]);
            }
            Ok(Vec::new())
        }

        async fn execute(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            Ok(0)
        }

        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
    }

    #[test]
    fn plan_timeline_without_license_attestation_refuses_even_when_oracle_enables_pack() {
        let dispatcher = OracleDispatcher::new(Box::new(PlanTimelineMock));
        let error = dispatcher
            .dispatch(
                "oracle_plan_timeline",
                json!({ "sql_id": "ABC123DEF4567", "max_points": 20 }),
            )
            .expect_err("Oracle activation does not establish license ownership");

        assert_eq!(error.error_class, ErrorClass::PolicyDenied, "{error:?}");
    }

    #[test]
    fn serves_a_snapshot_bounded_plan_cost_timeline() {
        let dispatcher =
            licensed_diagnostics_dispatcher(Box::new(PlanTimelineMock), default_read_only_level());
        let out = dispatcher
            .dispatch(
                "oracle_plan_timeline",
                json!({ "sql_id": "ABC123DEF4567", "max_points": 20 }),
            )
            .expect("licensed timeline dispatches");

        assert_eq!(out["sql_id"], json!("abc123def4567"));
        assert_eq!(out["points"][0]["snapshot_id"], json!(42));
        assert_eq!(out["points"][0]["plan_hash_value"], json!(7_654_321));
        assert_eq!(out["points"][0]["optimizer_cost"], json!(19));
        assert!(
            out["note"]
                .as_str()
                .is_some_and(|note| note.contains("not exact historical SCNs"))
        );
    }
}

/// C1–C7: the read-only `oracle_db_health` suite. The framework dispatches the
/// requested subchecks, aggregates findings tagged with severity + source view,
/// and — per C1's load-bearing AC — never lets a missing privilege become a raw
/// ORA-/hard failure: it degrades DBA_*→ALL_*, then yields a structured skip.
mod db_health {
    use super::*;
    use std::sync::Arc;

    /// A mock that fails every query (no DBA_* and no ALL_* access) so every
    /// subcheck must degrade to a structured skip.
    struct NoPrivilegeMock;
    #[async_trait::async_trait(?Send)]
    impl OracleConnection for NoPrivilegeMock {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }
        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo {
                current_schema: Some("APP".to_owned()),
                ..Default::default()
            })
        }
        async fn query_rows(
            &self,
            _cx: &Cx,
            _sql: &str,
            _b: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            Err(DbError::Query(
                "ORA-00942: table or view does not exist".to_owned(),
            ))
        }
        async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
            Ok(0)
        }
        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
    }

    fn dispatcher_with(conn: impl OracleConnection + 'static) -> OracleDispatcher {
        OracleDispatcher::new_switchable(
            Box::new(conn),
            Some("dev".to_owned()),
            read_write_level(),
            Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        )
    }

    #[test]
    fn all_runs_every_subcheck_and_returns_findings() {
        // OneRowMock answers any query, so every probe + subcheck succeeds.
        let out = dispatcher_with(OneRowMock)
            .dispatch("oracle_db_health", json!({ "health_type": "all" }))
            .expect("db_health dispatches");
        let findings = out["findings"].as_array().expect("findings array");
        assert_eq!(findings.len(), 6, "all six subchecks produce a finding");
        // Every finding carries a subcheck, severity, and source_view.
        for f in findings {
            assert!(f["subcheck"].is_string());
            assert!(f["severity"].is_string());
            assert!(f["source_view"].is_string());
        }
        assert_eq!(
            out["checks_run"].as_array().expect("checks_run").len(),
            6,
            "nothing skipped when the views are readable"
        );
        assert!(
            out["checks_skipped"]
                .as_array()
                .expect("checks_skipped")
                .is_empty()
        );
        assert!(
            out["unknown_checks"]
                .as_array()
                .expect("unknown")
                .is_empty()
        );
    }

    #[test]
    fn comma_list_runs_only_the_requested_subchecks() {
        let out = dispatcher_with(OneRowMock)
            .dispatch(
                "oracle_db_health",
                json!({ "health_type": "invalid_objects, sequence_ceiling" }),
            )
            .expect("db_health dispatches");
        let run: Vec<&str> = out["checks_run"]
            .as_array()
            .expect("checks_run")
            .iter()
            .map(|v| v.as_str().expect("name"))
            .collect();
        assert_eq!(run, vec!["invalid_objects", "sequence_ceiling"]);
    }

    #[test]
    fn unknown_subcheck_is_reported_not_fatal() {
        let out = dispatcher_with(OneRowMock)
            .dispatch(
                "oracle_db_health",
                json!({ "health_type": "invalid_objects, not_a_real_check" }),
            )
            .expect("db_health tolerates an unknown subcheck");
        assert_eq!(out["checks_run"], json!(["invalid_objects"]));
        assert_eq!(out["unknown_checks"], json!(["not_a_real_check"]));
    }

    #[test]
    fn missing_privilege_yields_a_structured_skip_never_an_error() {
        // No DBA_* and no ALL_* access: the whole suite must still succeed,
        // every subcheck reported as a structured skip (never a raw ORA-).
        let out = dispatcher_with(NoPrivilegeMock)
            .dispatch("oracle_db_health", json!({ "health_type": "all" }))
            .expect("db_health never hard-fails on privilege");
        assert!(
            out["checks_run"].as_array().expect("checks_run").is_empty(),
            "no subcheck could read its view"
        );
        assert_eq!(
            out["checks_skipped"]
                .as_array()
                .expect("checks_skipped")
                .len(),
            6,
            "every subcheck degraded to a skip"
        );
        let findings = out["findings"].as_array().expect("findings");
        for f in findings {
            assert_eq!(f["detail"]["status"], json!("skipped"));
            assert_eq!(f["severity"], json!("info"));
            // Structured skip carries the views it tried, not a raw ORA- bubble.
            assert!(f["detail"]["attempted_views"].is_array());
            assert!(
                !f["summary"].as_str().unwrap_or("").contains("ORA-"),
                "skip summary must not surface a raw ORA- error"
            );
        }
    }
}

/// A1 (oraclemcp-040-epic-wp-a-ia1.1): the fresh-per-request read-only
/// backstop, exercised
/// END TO END through the real dispatch path (not just the unit-tested
/// `ReadOnlyBackstop` primitive). These prove the backstop is WIRED into
/// `oracle_query`/`oracle_execute` on the pinned session: a fresh read-only
/// transaction begins for every `READ_ONLY` request, a committed external change
/// becomes visible on the next request, and a gated write is never blocked.
mod read_only_backstop_wiring {
    use super::*;
    use oraclemcp_guard::SET_TRANSACTION_READ_ONLY;

    /// Records every `execute` (so the backstop statement is observable) and
    /// returns rows for `query_rows` (so a `oracle_query` succeeds). The execute
    /// log lets a test assert the backstop is issued lazily and at the right
    /// transaction boundaries through the real dispatcher.
    #[derive(Default)]
    struct BackstopRecordingState {
        executed: Mutex<Vec<String>>,
        events: Mutex<Vec<String>>,
        read_only_transaction: AtomicBool,
        fail_next_rollback: AtomicBool,
        committed_freshness_value: Mutex<String>,
        read_only_snapshot_value: Mutex<String>,
    }

    struct BackstopRecordingMock {
        state: Arc<BackstopRecordingState>,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for BackstopRecordingMock {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }
        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo {
                current_schema: Some("APP".to_owned()),
                ..Default::default()
            })
        }
        async fn query_rows(
            &self,
            _cx: &Cx,
            sql: &str,
            binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            if sql == CatalogQueryId::GetSource.spec().sql {
                return Ok(mock_plain_table_dictionary(
                    CatalogQueryId::ClosureSource.spec().sql,
                    binds,
                )
                .unwrap_or_default());
            }
            if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
                return Ok(rows);
            }
            if sql
                .to_ascii_lowercase()
                .contains("from app.freshness_probe")
            {
                let value = if self.state.read_only_transaction.load(Ordering::SeqCst) {
                    self.state
                        .read_only_snapshot_value
                        .lock()
                        .expect("freshness snapshot mutex")
                        .clone()
                } else {
                    self.state
                        .committed_freshness_value
                        .lock()
                        .expect("freshness committed mutex")
                        .clone()
                };
                return Ok(vec![OracleRow {
                    columns: vec![("V".to_owned(), OracleCell::new("VARCHAR2", Some(value)))],
                }]);
            }
            if sql
                .to_ascii_lowercase()
                .contains("get_system_change_number")
            {
                return Ok(vec![OracleRow {
                    columns: vec![(
                        "OBSERVED_SCN".to_owned(),
                        OracleCell::new("NUMBER", Some("424242".to_owned())),
                    )],
                }]);
            }
            if let Some(rows) = mock_approval_count_rows(sql) {
                return Ok(rows);
            }
            Ok(vec![OracleRow {
                columns: vec![(
                    "N".to_owned(),
                    OracleCell::new("NUMBER", Some("1".to_owned())),
                )],
            }])
        }
        async fn query_rows_with_serialize_options(
            &self,
            cx: &Cx,
            sql: &str,
            b: &[OracleBind],
            _opts: &SerializeOptions,
        ) -> Result<Vec<OracleRow>, DbError> {
            self.query_rows(cx, sql, b).await
        }
        async fn execute(&self, _cx: &Cx, sql: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
            self.state
                .executed
                .lock()
                .expect("exec mutex")
                .push(sql.to_owned());
            self.state
                .events
                .lock()
                .expect("events mutex")
                .push(sql.to_owned());
            if sql == SET_TRANSACTION_READ_ONLY {
                self.state
                    .read_only_transaction
                    .store(true, Ordering::SeqCst);
                *self
                    .state
                    .read_only_snapshot_value
                    .lock()
                    .expect("freshness snapshot mutex") = self
                    .state
                    .committed_freshness_value
                    .lock()
                    .expect("freshness committed mutex")
                    .clone();
            } else if self.state.read_only_transaction.load(Ordering::SeqCst)
                && DEFAULT_CLASSIFIER
                    .classify(sql)
                    .required_level
                    .is_some_and(|level| level >= OperatingLevel::ReadWrite)
            {
                return Err(DbError::Execute(
                    "ORA-01456: may not perform insert/delete/update operation inside a READ ONLY transaction"
                        .to_owned(),
                ));
            }
            Ok(0)
        }
        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            self.state
                .events
                .lock()
                .expect("events mutex")
                .push("ROLLBACK".to_owned());
            if self.state.fail_next_rollback.swap(false, Ordering::SeqCst) {
                return Err(DbError::Cancelled(
                    "injected read-only transition rollback failure".to_owned(),
                ));
            }
            self.state
                .read_only_transaction
                .store(false, Ordering::SeqCst);
            Ok(())
        }
    }

    fn elevate_session(dispatcher: &OracleDispatcher, level: &str) {
        let preview = dispatcher
            .dispatch(
                "oracle_set_session_level",
                json!({ "level": level, "ttl_seconds": 60 }),
            )
            .expect("elevation preview");
        let confirm = preview["confirmation"]["confirm"]
            .as_str()
            .expect("elevation confirmation")
            .to_owned();
        dispatcher
            .dispatch(
                "oracle_set_session_level",
                json!({
                    "level": level,
                    "ttl_seconds": 60,
                    "execute": true,
                    "confirm": confirm,
                }),
            )
            .expect("confirmed elevation");
    }

    fn backstop_statements(state: &Arc<BackstopRecordingState>) -> usize {
        state
            .executed
            .lock()
            .expect("exec mutex")
            .iter()
            .filter(|sql| sql.as_str() == SET_TRANSACTION_READ_ONLY)
            .count()
    }

    #[test]
    fn generated_dictionary_reads_arm_backstop_and_audit_as_system() {
        use oraclemcp_audit::{
            AuditError, AuditOutcome, AuditRecord, AuditSink, AuditSubject, MemoryAuditSink,
            SigningKey,
        };

        struct SharedSink(Arc<MemoryAuditSink>);
        impl AuditSink for SharedSink {
            fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
                self.0.append(record)
            }

            fn append_with_verdict_certificate(
                &self,
                record: &AuditRecord,
                certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
            ) -> Result<(), AuditError> {
                self.0.append_with_verdict_certificate(record, certificate)
            }

            fn flush(&self) -> Result<(), AuditError> {
                self.0.flush()
            }
        }

        let state = Arc::new(BackstopRecordingState::default());
        let sink = Arc::new(MemoryAuditSink::new());
        let auditor = Arc::new(Auditor::new(
            Box::new(SharedSink(sink.clone())),
            SigningKey::new("test-key", b"generated-read-audit-test-key-123".to_vec())
                .expect("valid test key"),
        ));
        let dispatcher = OracleDispatcher::new_with_profile(
            Box::new(BackstopRecordingMock {
                state: state.clone(),
            }),
            Some("dev".to_owned()),
        )
        .with_auditor(auditor);

        dispatcher
            .dispatch("oracle_list_schemas", json!({ "limit": 5 }))
            .expect("generated dictionary read succeeds");

        assert_eq!(
            backstop_statements(&state),
            1,
            "generated reads on the pinned session assert SET TRANSACTION READ ONLY"
        );
        let records = sink.records();
        assert_eq!(records.len(), 2, "pending + succeeded audit records");
        let subject = AuditSubject::new("system", "generated-read").with_authn_method("server");
        assert_eq!(records[0].subject, subject);
        assert_eq!(records[1].subject, subject);
        assert_eq!(records[0].tool, "oracle_list_schemas");
        assert_eq!(records[1].tool, "oracle_list_schemas");
        assert_eq!(records[0].danger_level, "SAFE");
        assert_eq!(records[1].danger_level, "SAFE");
        assert_eq!(records[0].outcome, AuditOutcome::Pending);
        assert_eq!(records[1].outcome, AuditOutcome::Succeeded);
        assert_eq!(records[0].observed_scn, Some(424_242));
        assert_eq!(records[1].observed_scn, Some(424_242));
        assert_eq!(
            records[0].sql_preview,
            "<sql text redacted; see sql_sha256>"
        );
        assert!(records[0].sql_sha256.starts_with("sha256:"));
        assert!(records[0].hash_is_valid());
        assert!(records[1].hash_is_valid());
    }

    #[test]
    fn read_only_lane_observes_a_committed_change_on_its_next_read() {
        // Regression for oraclemcp-8s77. Oracle READ ONLY transactions retain
        // one transaction-level snapshot. The first query starts one at
        // "before"; a different session then commits "after". The second
        // query on THIS SAME dispatcher must begin a fresh, still-read-only
        // transaction and observe that commit.
        let state = Arc::new(BackstopRecordingState::default());
        *state
            .committed_freshness_value
            .lock()
            .expect("freshness committed mutex") = "before".to_owned();
        let dispatcher = OracleDispatcher::new_with_profile(
            Box::new(BackstopRecordingMock {
                state: state.clone(),
            }),
            Some("dev".to_owned()),
        );
        let sql = "SELECT v FROM app.freshness_probe WHERE id = 1";
        let before = dispatcher
            .dispatch("oracle_query", json!({ "sql": sql }))
            .expect("first read succeeds under the backstop");
        assert_eq!(before["rows"], json!([{ "V": "before" }]));

        // Simulate an independent writer committing after the first read. The
        // served READ_ONLY lane never writes, so this is precisely the commit
        // it must observe on its next request.
        *state
            .committed_freshness_value
            .lock()
            .expect("freshness committed mutex") = "after".to_owned();

        let after = dispatcher
            .dispatch("oracle_query", json!({ "sql": sql }))
            .expect("second read succeeds under a fresh backstop");
        assert_eq!(after["rows"], json!([{ "V": "after" }]));
        assert_eq!(
            backstop_statements(&state),
            2,
            "each READ_ONLY request begins a fresh transaction while retaining Oracle's read-only enforcement"
        );
        assert!(
            state.read_only_transaction.load(Ordering::SeqCst),
            "the second read remains protected by SET TRANSACTION READ ONLY"
        );
    }

    #[test]
    fn gated_write_disarms_then_next_read_re_asserts() {
        // READ_WRITE session. A read arms the backstop; a gated UPDATE
        // (commit=true) disarms it BEFORE it runs so the write is not blocked;
        // the next read re-asserts the backstop on the fresh transaction.
        let state = Arc::new(BackstopRecordingState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(BackstopRecordingMock {
                state: state.clone(),
            }),
            Some("dev".to_owned()),
            read_write_level(),
        );
        // A read at READ_WRITE does NOT arm the backstop (a write may be
        // authorized); prove the read path is a no-op above READ_ONLY.
        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("read at read/write");
        assert_eq!(
            backstop_statements(&state),
            0,
            "no SET TRANSACTION READ ONLY at READ_WRITE — a legitimate write must not be blocked"
        );

        // A gated write that commits — must succeed (not refused by the backstop)
        // and the executed log must NOT contain a SET TRANSACTION READ ONLY
        // immediately gating it.
        let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
        let confirm = preview_confirm(&dispatcher, sql);
        let out = dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": sql, "commit": true, "confirm": confirm }),
            )
            .expect("gated write is not blocked by the read-only backstop");
        assert_eq!(out["executed"], json!(true));
        assert_eq!(out["committed"], json!(true));
        assert_eq!(
            backstop_statements(&state),
            0,
            "the authorized write path never issues SET TRANSACTION READ ONLY"
        );
    }

    #[test]
    fn read_then_elevate_then_governed_dml_rolls_back_read_only_transaction_first() {
        let state = Arc::new(BackstopRecordingState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(BackstopRecordingMock {
                state: state.clone(),
            }),
            Some("dev".to_owned()),
            SessionLevelState::new(OperatingLevel::ReadWrite, false),
        );

        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("read arms a real read-only transaction");
        assert!(state.read_only_transaction.load(Ordering::SeqCst));

        elevate_session(&dispatcher, "READ_WRITE");
        let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
        let out = dispatcher
            .dispatch("oracle_execute", json!({ "sql": sql }))
            .expect("rollback-by-default DML runs after ending the read-only transaction");
        assert_eq!(out["executed"], json!(true));
        assert_eq!(out["committed"], json!(false));
        assert!(!state.read_only_transaction.load(Ordering::SeqCst));

        let events = state.events.lock().expect("events mutex").clone();
        let write = events
            .iter()
            .position(|event| event.contains("UPDATE employees"))
            .expect("governed DML reached the mock");
        assert_eq!(
            events.get(write.wrapping_sub(1)).map(String::as_str),
            Some("ROLLBACK"),
            "the real Oracle transaction boundary must precede the governed DML"
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| event.as_str() == "ROLLBACK")
                .count(),
            3,
            "one reset arms the backstop, one clears it before DML, and rollback-by-default cleans up the DML"
        );
    }

    #[test]
    fn write_auth_backstop_clear_failure_quarantines() {
        let state = Arc::new(BackstopRecordingState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(BackstopRecordingMock {
                state: state.clone(),
            }),
            Some("dev".to_owned()),
            SessionLevelState::new(OperatingLevel::ReadWrite, false),
        );
        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("read arms a real read-only transaction");
        elevate_session(&dispatcher, "READ_WRITE");
        state.fail_next_rollback.store(true, Ordering::SeqCst);

        let sql = "UPDATE employees SET name = name WHERE employee_id = 100";
        let error = dispatcher
            .dispatch("oracle_execute", json!({ "sql": sql }))
            .expect_err("an uncertain transition rollback must fail before execute");
        assert_eq!(error.error_class, ErrorClass::ConnectionFailed);
        assert!(
            error
                .message
                .contains("approved statement was not executed"),
            "{error:?}"
        );
        assert!(
            state
                .executed
                .lock()
                .expect("exec mutex")
                .iter()
                .all(|statement| !statement.contains("UPDATE employees")),
            "governed DML must not reach Oracle after transition rollback failure"
        );
        assert!(
            state.read_only_transaction.load(Ordering::SeqCst),
            "a failed rollback must not claim the read-only transaction was cleared"
        );
        let quarantine = dispatcher
            .connection_quarantine()
            .expect("quarantine lock")
            .expect("rollback failure quarantines");
        assert_eq!(quarantine.outcome, AuditOutcome::UnknownDiscarded);

        let retry = dispatcher
            .dispatch("oracle_execute", json!({ "sql": sql }))
            .expect_err("the quarantined pinned session must not be reused");
        assert_eq!(retry.error_class, ErrorClass::RuntimeStateRequired);
    }

    #[cfg(not(feature = "plsql-intelligence"))]
    #[test]
    fn ddl_preview_preserves_backstop_and_confirmed_compile_clears_it_before_effect() {
        let state = Arc::new(BackstopRecordingState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(BackstopRecordingMock {
                state: Arc::clone(&state),
            }),
            Some("dev".to_owned()),
            SessionLevelState::new(OperatingLevel::Ddl, false),
        );
        dispatcher
            .dispatch("oracle_query", json!({"sql":"SELECT 1 FROM dual"}))
            .expect("read arms the backstop");
        elevate_session(&dispatcher, "DDL");
        for mode in 0..3 {
            let mut args = json!({"object_type":"PACKAGE","name":"EMP_API"});
            if mode > 0 {
                args["execute"] = json!(true);
            }
            if mode == 2 {
                args["confirm"] = json!("unavailable-compile-proof-token");
            }
            let error = dispatcher
                .dispatch("oracle_compile_object", args)
                .expect_err("engine-free compile refuses before clearing read-only state");
            assert_engine_free_compile_error(&error);
            assert!(state.read_only_transaction.load(Ordering::SeqCst));
            let events = state.events.lock().expect("events mutex");
            assert!(
                !events
                    .iter()
                    .any(|event| event.contains("ALTER PACKAGE") || event == "COMMIT")
            );
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event.as_str() == "ROLLBACK")
                    .count(),
                1
            );
        }
    }

    #[cfg(feature = "plsql-intelligence")]
    #[test]
    fn ddl_preview_preserves_backstop_and_confirmed_compile_clears_it_before_effect() {
        let state = Arc::new(BackstopRecordingState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(BackstopRecordingMock {
                state: state.clone(),
            }),
            Some("dev".to_owned()),
            SessionLevelState::new(OperatingLevel::Ddl, false),
        );
        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("read arms a real read-only transaction");
        elevate_session(&dispatcher, "DDL");

        let preview = dispatcher
            .dispatch(
                "oracle_compile_object",
                json!({ "object_type": "PACKAGE", "name": "EMP_API" }),
            )
            .expect("compile preview");
        assert!(state.read_only_transaction.load(Ordering::SeqCst));
        assert_eq!(
            state
                .events
                .lock()
                .expect("events mutex")
                .iter()
                .filter(|event| event.as_str() == "ROLLBACK")
                .count(),
            1,
            "preview-only work must preserve the armed transaction"
        );
        let confirm = preview["confirmation"]["confirm"]
            .as_str()
            .expect("compile confirmation")
            .to_owned();
        dispatcher
            .dispatch(
                "oracle_compile_object",
                json!({
                    "object_type": "PACKAGE",
                    "name": "EMP_API",
                    "execute": true,
                    "confirm": confirm,
                }),
            )
            .expect("confirmed compile runs after the transaction transition");

        let events = state.events.lock().expect("events mutex").clone();
        let ddl = events
            .iter()
            .position(|event| event.contains("ALTER PACKAGE"))
            .expect("compile DDL reached the mock");
        assert_eq!(
            events.get(ddl.wrapping_sub(1)).map(String::as_str),
            Some("ROLLBACK"),
            "the real transaction boundary must precede confirmed DDL"
        );
    }

    #[test]
    fn read_only_session_write_attempt_is_classifier_blocked_with_backstop_set() {
        // Defense-in-depth contract: on a READ_ONLY session a read arms the
        // backstop; an attempted write via oracle_execute is refused by the
        // CLASSIFIER (layer C) before it reaches the DB, while the backstop
        // (layer B) is already set so even a misclassified write would raise
        // ORA-01456 at the engine. (A real ORA-01456 is asserted by the live-xe
        // test; offline we assert the layered posture deterministically.)
        let state = Arc::new(BackstopRecordingState::default());
        let dispatcher = OracleDispatcher::new_with_profile(
            Box::new(BackstopRecordingMock {
                state: state.clone(),
            }),
            Some("dev".to_owned()),
        );
        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("read arms the backstop");
        assert_eq!(
            backstop_statements(&state),
            1,
            "backstop set on the read path"
        );

        let err = dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": "UPDATE employees SET name = name WHERE employee_id = 100" }),
            )
            .expect_err("a write on a READ_ONLY session is refused");
        assert!(
            matches!(
                err.error_class,
                ErrorClass::OperatingLevelTooLow | ErrorClass::ForbiddenStatement
            ),
            "write refused by the operating-level gate, not silently run: {:?}",
            err.error_class
        );
        assert!(state.read_only_transaction.load(Ordering::SeqCst));
        assert_eq!(
            state
                .events
                .lock()
                .expect("events mutex")
                .iter()
                .filter(|event| event.as_str() == "ROLLBACK")
                .count(),
            1,
            "a refused write must not end the armed read-only transaction"
        );
    }

    #[test]
    fn profile_switch_resets_the_backstop_so_the_new_session_re_asserts() {
        // After a profile switch the pinned session is replaced; the new
        // session's first read must re-assert the backstop on its own
        // transaction.
        let first = Arc::new(BackstopRecordingState::default());
        let second = Arc::new(BackstopRecordingState::default());
        let second_for_connector = second.clone();
        let dispatcher = OracleDispatcher::new_switchable(
            Box::new(BackstopRecordingMock {
                state: first.clone(),
            }),
            Some("dev".to_owned()),
            default_read_only_level(),
            Arc::new(move |_cx, _profile| {
                let state = second_for_connector.clone();
                Box::pin(async move { Ok(session_bundle(BackstopRecordingMock { state })) })
            }),
        );
        // Arm on the first session.
        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("read on first session");
        assert_eq!(backstop_statements(&first), 1);

        // Switch profiles (replaces the pinned session, resets the backstop).
        dispatcher
            .dispatch("oracle_switch_profile", json!({ "profile": "other" }))
            .expect("switch profile");

        // The new session's first read re-asserts on its own transaction.
        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("read on second session");
        assert_eq!(
            backstop_statements(&second),
            1,
            "the new pinned session re-asserts SET TRANSACTION READ ONLY on its first read"
        );
    }
}

// ===================================================================
// K10 — streaming query results (incremental fetch + chunked delivery)
// ===================================================================

/// A read mock that HONORS the `OFFSET n ROWS FETCH NEXT m ROWS ONLY` envelope
/// the server wraps around a proven SELECT, so a streamed/resumed page returns
/// the true next window of a fixed dataset. This lets the dispatcher's streaming
/// path be proven byte-identical to a single full read.
struct StreamOffsetMock {
    total: usize,
}

impl StreamOffsetMock {
    fn window(sql: &str) -> (usize, usize) {
        let after = |marker: &str| -> Option<usize> {
            let idx = sql.find(marker)? + marker.len();
            sql[idx..]
                .split_whitespace()
                .next()
                .and_then(|tok| tok.parse::<usize>().ok())
        };
        (
            after("OFFSET ").unwrap_or(0),
            after("FETCH NEXT ").unwrap_or(usize::MAX),
        )
    }
}

fn stream_offset_row(i: usize) -> OracleRow {
    OracleRow {
        columns: vec![
            (
                "ID".to_owned(),
                OracleCell::new("NUMBER", Some(format!("{}", i * 11 + 3))),
            ),
            (
                "NAME".to_owned(),
                OracleCell::new("VARCHAR2", Some(format!("row-{i}"))),
            ),
        ],
    }
}

struct RowStreamMock {
    total: usize,
    stream_opens: Arc<AtomicUsize>,
    stream_recovers: Arc<AtomicUsize>,
}

impl RowStreamMock {
    fn rows(&self, sql: &str) -> Vec<OracleRow> {
        let (offset, fetch) = StreamOffsetMock::window(sql);
        let end = offset.saturating_add(fetch).min(self.total);
        let start = offset.min(self.total);
        (start..end).map(stream_offset_row).collect()
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for RowStreamMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        Ok(self.rows(sql))
    }
    async fn query_row_stream(
        &self,
        _cx: &Cx,
        sql: &str,
        _binds: &[OracleBind],
        _arraysize: usize,
        _serialize_opts: &SerializeOptions,
    ) -> Result<QueryRowStreamStart, DbError> {
        self.stream_opens.fetch_add(1, Ordering::SeqCst);
        Ok(QueryRowStreamStart::Stream(
            QueryRowStream::from_static_rows_for_testing(
                vec!["ID".to_owned(), "NAME".to_owned()],
                self.rows(sql),
                Some(Arc::clone(&self.stream_recovers)),
            ),
        ))
    }
    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for StreamOffsetMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }
    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            current_schema: Some("APP".to_owned()),
            ..Default::default()
        })
    }
    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        let (offset, fetch) = Self::window(sql);
        let end = offset.saturating_add(fetch).min(self.total);
        let start = offset.min(self.total);
        Ok((start..end).map(stream_offset_row).collect())
    }
    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }
    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

#[test]
fn row_streaming_dispatch_emits_one_sse_frame_per_row_byte_identically() {
    let stream_opens = Arc::new(AtomicUsize::new(0));
    let stream_recovers = Arc::new(AtomicUsize::new(0));
    let dispatcher = OracleDispatcher::new_with_profile(
        Box::new(RowStreamMock {
            total: 4,
            stream_opens: Arc::clone(&stream_opens),
            stream_recovers: Arc::clone(&stream_recovers),
        }),
        Some("dev".to_owned()),
    );
    let full = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT id, name FROM t", "max_rows": 1000 }),
        )
        .expect("full read");
    let full_rows = full["rows"].as_array().expect("rows").clone();

    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    let (outcome, frames) = runtime.block_on(async {
        let cx = Cx::current().expect("block_on installs a current Cx");
        let (frames_tx, mut frames_rx) = mpsc::channel(8);
        let outcome = dispatcher
            .dispatch_stream(
                &cx,
                DispatchContext::default(),
                "oracle_query",
                json!({ "sql": "SELECT id, name FROM t", "streaming": true, "max_rows": 2 }),
                frames_tx,
            )
            .await;
        let mut frames = Vec::new();
        while let Ok(frame) = frames_rx.recv(&cx).await {
            frames.push(frame);
        }
        (outcome, frames)
    });
    let final_value = match outcome {
        Outcome::Ok(value) => value,
        other => panic!("streaming dispatch should succeed, got {other:?}"),
    };
    assert_eq!(final_value["streaming"], json!(true));
    assert_eq!(final_value["streaming_mode"], json!("rows"));
    assert_eq!(final_value["row_count"], json!(4));
    assert_eq!(stream_opens.load(Ordering::SeqCst), 1);
    assert_eq!(stream_recovers.load(Ordering::SeqCst), 1);

    let mut streamed_rows = Vec::new();
    for (idx, frame) in frames.into_iter().enumerate() {
        match frame {
            ToolStreamFrame::Row { seq, row } => {
                assert_eq!(seq, idx as u64);
                streamed_rows.push(row);
            }
            other => panic!("row streaming emitted unexpected frame: {other:?}"),
        }
    }
    assert_eq!(
        streamed_rows, full_rows,
        "row frames concatenate byte-identically to a full eager read"
    );
}

#[test]
fn streaming_write_refusal_opens_zero_row_streams() {
    let stream_opens = Arc::new(AtomicUsize::new(0));
    let dispatcher = OracleDispatcher::new_with_profile(
        Box::new(RowStreamMock {
            total: 4,
            stream_opens: Arc::clone(&stream_opens),
            stream_recovers: Arc::new(AtomicUsize::new(0)),
        }),
        Some("dev".to_owned()),
    );
    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    let outcome = runtime.block_on(async {
        let cx = Cx::current().expect("block_on installs a current Cx");
        let (frames_tx, _frames_rx) = mpsc::channel(4);
        dispatcher
            .dispatch_stream(
                &cx,
                DispatchContext::default(),
                "oracle_query",
                json!({ "sql": "DELETE FROM t", "streaming": true }),
                frames_tx,
            )
            .await
    });
    match outcome {
        Outcome::Err(err) => assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow),
        other => panic!("streaming write should be refused, got {other:?}"),
    }
    assert_eq!(
        stream_opens.load(Ordering::SeqCst),
        0,
        "the read-only guard must refuse DELETE before opening a row stream"
    );
}

#[test]
fn row_streaming_recovers_when_receiver_disconnects_under_backpressure() {
    let stream_opens = Arc::new(AtomicUsize::new(0));
    let stream_recovers = Arc::new(AtomicUsize::new(0));
    let dispatcher = OracleDispatcher::new_with_profile(
        Box::new(RowStreamMock {
            total: 3,
            stream_opens: Arc::clone(&stream_opens),
            stream_recovers: Arc::clone(&stream_recovers),
        }),
        Some("dev".to_owned()),
    );
    let (frames_tx, mut frames_rx) = mpsc::channel(1);
    let (done_tx, done_rx) = std_mpsc::channel();
    let join = std::thread::spawn(move || {
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds");
        let outcome = runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            dispatcher
                .dispatch_stream(
                    &cx,
                    DispatchContext::default(),
                    "oracle_query",
                    json!({ "sql": "SELECT id, name FROM t", "streaming": true, "max_rows": 2 }),
                    frames_tx,
                )
                .await
        });
        let _ = done_tx.send(outcome);
    });

    let runtime = RuntimeBuilder::current_thread()
        .build()
        .expect("asupersync test runtime builds");
    runtime.block_on(async {
        let cx = Cx::current().expect("block_on installs a current Cx");
        let first = frames_rx.recv(&cx).await.expect("first row frame");
        assert!(matches!(first, ToolStreamFrame::Row { seq: 0, .. }));
    });
    drop(frames_rx);

    let outcome = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("bounded sender should unblock when receiver disconnects");
    join.join().expect("streaming dispatch thread joined");
    match outcome {
        Outcome::Err(err) => assert_eq!(err.error_class, ErrorClass::Timeout),
        other => panic!("disconnect should end with a timeout-class tool error, got {other:?}"),
    }
    assert_eq!(stream_opens.load(Ordering::SeqCst), 1);
    assert_eq!(
        stream_recovers.load(Ordering::SeqCst),
        1,
        "disconnect must recover the owned row stream before returning"
    );
}

#[test]
fn streaming_query_delivers_chunks_byte_identical_to_a_full_read() {
    // Full (non-streaming) read of all 23 rows in one page.
    let full_dispatcher = OracleDispatcher::new_with_profile(
        Box::new(StreamOffsetMock { total: 23 }),
        Some("dev".to_owned()),
    );
    let full = full_dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT id, name FROM t", "max_rows": 1000 }),
        )
        .expect("full read");
    let full_rows = full["rows"].as_array().expect("rows array").clone();
    assert_eq!(full_rows.len(), 23);
    assert_eq!(full["truncated"], json!(false));

    // Streaming read: 5-row pages -> 5 chunks (5,5,5,5,3).
    let dispatcher = OracleDispatcher::new_with_profile(
        Box::new(StreamOffsetMock { total: 23 }),
        Some("dev".to_owned()),
    );
    let streamed = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT id, name FROM t", "streaming": true, "max_rows": 5 }),
        )
        .expect("streaming read");
    assert_eq!(streamed["streaming"], json!(true));
    assert_eq!(streamed["columns"], json!(["ID", "NAME"]));
    assert_eq!(streamed["row_count"], json!(23));
    assert_eq!(streamed["truncated"], json!(false));
    assert_eq!(streamed["next_cursor"], Value::Null);

    let chunks = streamed["chunks"].as_array().expect("chunks array");
    assert_eq!(chunks.len(), 5, "ceil(23/5) = 5 chunks");

    // Concatenate every chunk's rows and prove BYTE-IDENTITY with the full read.
    let mut streamed_rows: Vec<Value> = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        assert_eq!(chunk["seq"], json!(i));
        let last = i + 1 == chunks.len();
        assert_eq!(chunk["last"], json!(last));
        if last {
            assert_eq!(chunk["row_count"], json!(3));
            assert_eq!(
                chunk["next_cursor"],
                Value::Null,
                "final chunk has no cursor"
            );
        } else {
            assert_eq!(chunk["row_count"], json!(5));
            let cursor = chunk["next_cursor"].as_str().expect("sealed cursor");
            assert!(
                cursor.parse::<usize>().is_err(),
                "next_cursor is a sealed, tamper-evident token, not a raw offset"
            );
        }
        streamed_rows.extend(chunk["rows"].as_array().expect("chunk rows").clone());
    }
    assert_eq!(
        streamed_rows, full_rows,
        "streamed chunks concatenate byte-identically to the full read"
    );
}

#[test]
fn streaming_resume_cursor_matches_a_manual_incremental_fetch() {
    // A streamed chunk's sealed next_cursor must be usable to resume a plain
    // (non-streaming) oracle_query and land on exactly the next window — proving
    // streaming and incremental cursor fetch share one cursor contract.
    let dispatcher = OracleDispatcher::new_with_profile(
        Box::new(StreamOffsetMock { total: 12 }),
        Some("dev".to_owned()),
    );
    let streamed = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT id, name FROM t", "streaming": true, "max_rows": 4 }),
        )
        .expect("streaming read");
    let chunks = streamed["chunks"].as_array().expect("chunks");
    let first_cursor = chunks[0]["next_cursor"]
        .as_str()
        .expect("cursor")
        .to_owned();

    // Resume a NON-streaming read with the streamed cursor.
    let resumed = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT id, name FROM t", "cursor": first_cursor, "max_rows": 4 }),
        )
        .expect("cursor resume");
    // The resumed page equals the SECOND streamed chunk's rows.
    assert_eq!(
        resumed["rows"], chunks[1]["rows"],
        "resuming with a streamed cursor yields the next chunk byte-identically"
    );
}

#[test]
fn streaming_never_bypasses_the_read_only_classifier() {
    // Streaming only changes DELIVERY: a non-read statement is refused BEFORE
    // any I/O exactly as it is on the inline path — the guard is untouched.
    let dispatcher = OracleDispatcher::new_with_profile(
        Box::new(StreamOffsetMock { total: 5 }),
        Some("dev".to_owned()),
    );
    let err = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "DELETE FROM t", "streaming": true }),
        )
        .expect_err("a write is refused even with streaming=true");
    // The classifier/level gate refuses the write (a DELETE exceeds the default
    // READ_ONLY level) before any I/O — streaming did not weaken the guard.
    assert_eq!(err.error_class, ErrorClass::OperatingLevelTooLow);
}

#[test]
fn streaming_is_mutually_exclusive_with_export_and_as_of() {
    let dispatcher = OracleDispatcher::new_with_profile(
        Box::new(StreamOffsetMock { total: 5 }),
        Some("dev".to_owned()),
    );
    let export_err = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT id FROM t", "streaming": true, "export": true }),
        )
        .expect_err("streaming + export refused");
    assert_eq!(export_err.error_class, ErrorClass::InvalidArguments);
    assert!(export_err.message.contains("mutually exclusive"));

    let as_of_err = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT id FROM t", "streaming": true, "as_of": { "scn": 42 } }),
        )
        .expect_err("streaming + as_of refused");
    assert_eq!(as_of_err.error_class, ErrorClass::InvalidArguments);
}

/// SEC-1 (plan §4-RS security-audit): a *stored* execute-grant is NEVER an
/// authorization input at apply. Once the session ceiling is lowered by ANY
/// path, a grant minted before the change must not run — the guard re-derives
/// authority from the LIVE lane state (the monotonic `grant_generation` + a
/// classifier re-gate against the current level), never from the stored verdict.
///
/// Bead `oraclemcp-release-073-iec3.2.10` (sec1). These are adversarial,
/// two-lane PROOFS: Lane A mints a grant, a lowering happens, and Lane A's
/// redemption is refused fail-closed. There are exactly three dispatch sites
/// that `grant_generation.saturating_add(1)` + `execute_grants.clear()`, namely
/// `close_with_cx` (lifecycle drop_elevation, already proven by
/// `lifecycle_close_rolls_back_and_revokes_execution_grants`), the profile-switch
/// commit block, and the `changed==true` `oracle_set_session_level` arm (which
/// covers both the explicit `action=drop` de-escalation AND a
/// `set_session_level` to a lower level).
///
/// AC2 exercises the switch plus both `set_session_level` lowerings here. The
/// TTL-expiry test documents the one lowering that does NOT invalidate the
/// grant (and why the served path is still safe).
#[cfg(test)]
mod sec1_stored_verdict_never_authorizes {
    use super::*;

    // A synthetic READ_WRITE write and a synthetic DDL statement (no live
    // identifiers). The UPDATE is used where we want the *lowered* ceiling to
    // still permit the statement (so grant-invalidation is the only thing that
    // can refuse it); the DDL is used for the AC1 "formerly-permitted DDL no
    // longer runs" narrative.
    const UPDATE_SQL: &str = "UPDATE hr.employees SET salary = salary WHERE employee_id = 1";
    const DDL_SQL: &str = "CREATE TABLE sec1_probe (id NUMBER)";

    /// A single-connection dispatcher whose mock RECORDS every executed
    /// statement (so we can prove nothing ran) and never panics.
    fn recording_dispatcher(level: SessionLevelState) -> (OracleDispatcher, Arc<ExecState>) {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(state.clone())),
            Some("dev".to_owned()),
            level,
        );
        (dispatcher, state)
    }

    /// A switchable dispatcher whose connector hands back a recording mock that
    /// shares the SAME `ExecState`, so an execute on either the pre- or
    /// post-switch session is observable through one handle.
    fn switchable_recording_dispatcher(
        level: SessionLevelState,
    ) -> (OracleDispatcher, Arc<ExecState>) {
        let state = Arc::new(ExecState::default());
        let connector_state = state.clone();
        let dispatcher = OracleDispatcher::new_switchable(
            Box::new(ExecRecordingMock::new(state.clone())),
            Some("dev".to_owned()),
            level,
            Arc::new(move |_cx, _profile| {
                let state = connector_state.clone();
                Box::pin(async move { Ok(session_bundle(ExecRecordingMock::new(state))) })
            }),
        );
        (dispatcher, state)
    }

    /// The statements the mock actually executed against the database.
    fn executed(state: &Arc<ExecState>) -> Vec<String> {
        state
            .executed
            .lock()
            .expect("exec mutex")
            .iter()
            .map(|(sql, _)| sql.clone())
            .collect()
    }

    /// Read/mutate the private dispatcher state directly (legal from this child
    /// module) so we can assert the generation counter and simulate a passive
    /// TTL expiry deterministically.
    fn with_state<R>(
        dispatcher: &OracleDispatcher,
        f: impl FnOnce(&mut DispatcherState) -> R,
    ) -> R {
        RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds")
            .block_on(async {
                let cx = Cx::current().expect("block_on installs a current Cx");
                let mut guard = match dispatcher.state.lock(&cx).await {
                    Ok(guard) => guard,
                    Err(_) => panic!("state mutex lock failed"),
                };
                f(&mut guard)
            })
    }

    /// AC1 — the two-lane proof, DDL flavor. Lane A mints an execute-grant for a
    /// DDL while the session permits DDL; Lane B (same shared state) drops the
    /// elevation to READ_ONLY; Lane A's redemption is REFUSED and the DDL never
    /// runs. The signed-reference redemption is refused by the live re-gate
    /// (OperatingLevelTooLow), and the remembered-token redemption is refused as
    /// UNKNOWN (the store was cleared) — proving the stored grant is dead, not
    /// merely gated.
    #[test]
    fn ac1_two_lane_pre_minted_ddl_grant_never_runs_after_elevation_dropped() {
        let (dispatcher, state) = recording_dispatcher(ddl_level());

        // Lane A: mint a DDL execute-grant.
        let lane_a = DispatchContext::default()
            .with_http_session_id("sess-a")
            .with_principal_key("oauth:subj-a")
            .with_lane_identity("lane-a", 1);
        let confirm = dispatcher
            .dispatch_with_context("oracle_preview_sql", json!({ "sql": DDL_SQL }), lane_a)
            .expect("preview")
            .pointer("/execute_confirmation/confirm")
            .and_then(Value::as_str)
            .expect("preview minted a DDL execute grant")
            .to_owned();

        // Lane B: lower the shared ceiling (drop the elevation to READ_ONLY).
        let lane_b = DispatchContext::default()
            .with_http_session_id("sess-b")
            .with_principal_key("oauth:subj-b")
            .with_lane_identity("lane-b", 1);
        dispatcher
            .dispatch_with_context(
                "oracle_set_session_level",
                json!({ "action": "drop" }),
                lane_b,
            )
            .expect("lane B drops the elevation");

        // Lane A: the stored DDL grant must not authorize anything now.
        let exec_err = dispatcher
            .dispatch_with_context(
                "oracle_execute",
                json!({ "sql": DDL_SQL, "confirm": confirm.clone(), "commit": true }),
                lane_a,
            )
            .expect_err("a DDL grant minted before the drop must be refused");
        assert!(
            matches!(
                exec_err.error_class,
                ErrorClass::OperatingLevelTooLow | ErrorClass::ChallengeRequired
            ),
            "fail-closed refusal, got {:?}: {}",
            exec_err.error_class,
            exec_err.message
        );
        assert!(
            executed(&state).is_empty(),
            "the DDL must NOT have reached the database"
        );

        // The grant is genuinely invalidated (the store was cleared), not just
        // gated: the remembered-token redemption is UNKNOWN — a grant-
        // invalidation refusal, independent of the current level.
        let token_err = dispatcher
            .dispatch_with_context("execute_approved", json!({ "token": confirm }), lane_a)
            .expect_err("the cleared grant is unknown");
        assert_eq!(token_err.error_class, ErrorClass::ChallengeRequired);
        assert!(
            token_err.message.contains("unknown or expired"),
            "grant-invalidation refusal expected: {}",
            token_err.message
        );
        assert!(executed(&state).is_empty(), "still nothing ran");
    }

    /// AC2 — EACH distinct level-lowering dispatch path invalidates a
    /// pre-minted grant. Table-driven over the three sites that clear+bump.
    /// For every path we assert, uniformly:
    ///   1. `grant_generation` advanced (the monotonic invalidation stamp), and
    ///   2. the signed-reference redemption is refused fail-closed and never
    ///      touches the database, and
    ///   3. the remembered-token redemption is refused as UNKNOWN (the store was
    ///      cleared) — a level-INDEPENDENT proof that the grant itself is dead,
    ///      isolating grant-invalidation from the belt-and-suspenders re-gate.
    #[test]
    fn ac2_every_lowering_path_refuses_and_never_executes() {
        struct LoweringPath {
            name: &'static str,
            build: fn() -> (OracleDispatcher, Arc<ExecState>),
            lower: fn(&OracleDispatcher),
        }

        let paths = [
            LoweringPath {
                name: "set_session_level action=drop (explicit drop_elevation)",
                build: || recording_dispatcher(ddl_level()),
                lower: |dispatcher| {
                    dispatcher
                        .dispatch("oracle_set_session_level", json!({ "action": "drop" }))
                        .expect("drop elevation");
                },
            },
            LoweringPath {
                name: "set_session_level to a lower level (DDL -> READ_WRITE)",
                build: || recording_dispatcher(ddl_level()),
                lower: |dispatcher| {
                    dispatcher
                        .dispatch(
                            "oracle_set_session_level",
                            json!({ "level": "READ_WRITE", "action": "apply" }),
                        )
                        .expect("lower to READ_WRITE");
                },
            },
            LoweringPath {
                name: "profile switch",
                build: || switchable_recording_dispatcher(ddl_level()),
                lower: |dispatcher| {
                    dispatcher
                        .dispatch("oracle_switch_profile", json!({ "profile": "other" }))
                        .expect("switch profile");
                },
            },
        ];

        for path in paths {
            let (dispatcher, state) = (path.build)();
            let confirm = preview_confirm(&dispatcher, UPDATE_SQL);
            let gen_before = with_state(&dispatcher, |s| s.grant_generation);

            (path.lower)(&dispatcher);

            // sec1/AC3: a mutant that DELETED `grant_generation.saturating_add(1)`
            // at this path's dispatch site would leave `gen_after == gen_before`
            // and fail this assert. A mutant that deleted `execute_grants.clear()`
            // / `execute_approved_tokens.clear()` would leave the token redeemable
            // and fail the "unknown or expired" assert below. (Mutation coverage
            // itself is bead D6.4; these asserts name the invariant it must kill.)
            let gen_after = with_state(&dispatcher, |s| s.grant_generation);
            assert!(
                gen_after > gen_before,
                "{}: grant_generation must advance ({gen_before} -> {gen_after})",
                path.name
            );

            // Signed-reference redemption is refused fail-closed and never runs.
            let exec_err = dispatcher
                .dispatch(
                    "oracle_execute",
                    json!({ "sql": UPDATE_SQL, "confirm": confirm.clone(), "commit": true }),
                )
                .expect_err(&format!(
                    "{}: a grant minted before the lowering must be refused",
                    path.name
                ));
            assert!(
                matches!(
                    exec_err.error_class,
                    ErrorClass::ChallengeRequired | ErrorClass::OperatingLevelTooLow
                ),
                "{}: fail-closed refusal, got {:?}: {}",
                path.name,
                exec_err.error_class,
                exec_err.message
            );
            assert!(
                executed(&state).is_empty(),
                "{}: the write must NOT reach the database",
                path.name
            );

            // Remembered-token redemption proves the store was CLEARED. This
            // refusal fires before any level re-gate, so it isolates
            // grant-invalidation from the classifier re-gate.
            let token_err = dispatcher
                .dispatch("execute_approved", json!({ "token": confirm }))
                .expect_err(&format!("{}: the cleared grant is unknown", path.name));
            assert_eq!(
                token_err.error_class,
                ErrorClass::ChallengeRequired,
                "{}",
                path.name
            );
            assert!(
                token_err.message.contains("unknown or expired"),
                "{}: grant-invalidation refusal expected: {}",
                path.name,
                token_err.message
            );
            assert!(
                executed(&state).is_empty(),
                "{}: still nothing ran",
                path.name
            );
        }
    }

    /// The precise SEC-1 statement: the stored verdict is never an authorization
    /// input EVEN WHEN the live gate would still allow the statement. Mint a
    /// READ_WRITE grant at DDL, then lower to READ_WRITE — the UPDATE is still
    /// within the (lowered) ceiling, so the classifier re-gate ALLOWS it; the
    /// ONLY thing that can refuse the redeem is the stale lane generation. This
    /// isolates grant-invalidation from the belt-and-suspenders re-gate.
    #[test]
    fn set_session_level_lower_refuses_stale_grant_even_when_live_gate_allows() {
        let (dispatcher, state) = recording_dispatcher(ddl_level());
        let confirm = preview_confirm(&dispatcher, UPDATE_SQL);

        dispatcher
            .dispatch(
                "oracle_set_session_level",
                json!({ "level": "READ_WRITE", "action": "apply" }),
            )
            .expect("lower DDL -> READ_WRITE");

        let err = dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": UPDATE_SQL, "confirm": confirm, "commit": true }),
            )
            .expect_err("stale grant refused although the live gate permits READ_WRITE");
        // Not a level gate (READ_WRITE is permitted) — a grant-invalidation
        // refusal that cites the lane generation.
        assert_eq!(
            err.error_class,
            ErrorClass::ChallengeRequired,
            "grant-invalidation (not a level gate) must refuse: {}",
            err.message
        );
        assert!(
            err.message.contains("generation"),
            "the refusal cites the lane generation: {}",
            err.message
        );
        assert!(executed(&state).is_empty(), "the UPDATE must NOT run");
    }

    /// Positive control: with NO lowering, the very same mint→redeem flow runs
    /// the statement exactly once. This proves the refusals above are caused by
    /// the lowering, not by an inert harness that never executes anything.
    #[test]
    fn control_valid_grant_runs_once_when_ceiling_is_not_lowered() {
        let (dispatcher, state) = recording_dispatcher(ddl_level());
        let confirm = preview_confirm(&dispatcher, UPDATE_SQL);
        let out = dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": UPDATE_SQL, "confirm": confirm, "commit": true }),
            )
            .expect("a fresh, un-lowered grant runs");
        assert_eq!(out["executed"], json!(true));
        let ran = executed(&state);
        assert_eq!(ran.len(), 1, "exactly one statement ran");
        assert!(
            ran[0].contains("UPDATE hr.employees"),
            "the previewed UPDATE ran: {}",
            ran[0]
        );
    }

    /// FINDING (honest verdict): the ONE level-lowering path that does NOT go
    /// through a clear+bump dispatch site is the PASSIVE elevation-window TTL
    /// expiry. When an `escalate_window` deadline lapses, the effective level
    /// drops back to the base with NO dispatch call, so `grant_generation` is
    /// unchanged and `execute_grants` is not cleared — the grant is NOT
    /// invalidated. This is safe on the SERVED path because the write apply path
    /// (`execute_sql_inner`) RE-CLASSIFIES and RE-GATES against the live level
    /// BEFORE consuming the grant, so a now-forbidden DDL is refused anyway.
    /// (The standalone `oraclemcp-core::oracle_query_execute` helper now performs
    /// the same re-classify + re-gate at apply-time — SEC-1, bead iec3.2.34 — so it
    /// is safe-by-construction if ever wired; it remains unwired on this surface.)
    #[test]
    fn ttl_elevation_expiry_is_caught_by_reclassify_not_by_grant_invalidation() {
        // Ceiling DDL, base current READ_ONLY: a *temporary* elevation to DDL.
        let (dispatcher, state) =
            recording_dispatcher(SessionLevelState::new(OperatingLevel::Ddl, false));

        // Real step-up elevation to DDL (this bumps the generation once).
        let preview = dispatcher
            .dispatch(
                "oracle_set_session_level",
                json!({ "level": "DDL", "ttl_seconds": 3600 }),
            )
            .expect("preview elevation");
        let confirm = preview["confirmation"]["confirm"]
            .as_str()
            .expect("elevation grant")
            .to_owned();
        dispatcher
            .dispatch(
                "oracle_set_session_level",
                json!({ "level": "DDL", "ttl_seconds": 3600, "execute": true, "confirm": confirm }),
            )
            .expect("elevate to DDL");

        // Mint a DDL grant while elevated.
        let ddl_confirm = preview_confirm(&dispatcher, DDL_SQL);
        let gen_at_mint = with_state(&dispatcher, |s| s.grant_generation);

        // Simulate the elevation TTL lapsing: re-arm an ALREADY-expired window,
        // exactly the post-expiry state (levels.rs auto-drops an expired window
        // in `effective_level`). This is a passive state transition — it does
        // NOT run through any dispatch site, so it neither bumps the generation
        // nor clears the grant store.
        with_state(&dispatcher, |s| {
            s.level
                .escalate_window(OperatingLevel::Ddl, std::time::Duration::from_secs(0))
                .expect("re-arm an already-expired elevation window");
        });
        let gen_after_expiry = with_state(&dispatcher, |s| s.grant_generation);

        // FINDING: TTL expiry does NOT invalidate the grant.
        assert_eq!(
            gen_after_expiry, gen_at_mint,
            "TTL expiry must not bump grant_generation (it is a passive drop)"
        );

        // Yet the pre-minted DDL grant STILL does not run: the served apply path
        // re-classifies + re-gates against the LIVE (post-expiry, READ_ONLY)
        // level and refuses the now-forbidden DDL BEFORE the grant is consumed.
        let err = dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": DDL_SQL, "confirm": ddl_confirm, "commit": true }),
            )
            .expect_err("expired-elevation DDL grant must be refused");
        assert_eq!(
            err.error_class,
            ErrorClass::OperatingLevelTooLow,
            "the live re-gate (not invalidation) refuses the now-forbidden DDL: {}",
            err.message
        );
        assert!(
            executed(&state).is_empty(),
            "the DDL must NOT run after the elevation window expired"
        );
    }
}

/// In-process approval wiring; Oracle invalidation behavior is tested live.
#[cfg(feature = "plsql-intelligence")]
mod dependents_preview {
    use super::*;

    struct DependentsConnection {
        denied: bool,
        verification_denied: bool,
        remote: bool,
        lost: bool,
    }

    fn row(fields: &[(&str, &str)]) -> OracleRow {
        OracleRow {
            columns: fields
                .iter()
                .map(|(key, value)| {
                    (
                        (*key).into(),
                        OracleCell::new("VARCHAR2", Some((*value).into())),
                    )
                })
                .collect(),
        }
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for DependentsConnection {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }
        async fn close(&self, _: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn ping(&self, _: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn describe(&self, _: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo {
                backend: Some(OracleBackend::RustOracle),
                current_schema: Some("APP".into()),
                session_user: Some("APP".into()),
                ..OracleConnectionInfo::default()
            })
        }
        async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
            panic!("preview executed SQL")
        }
        async fn commit(&self, _: &Cx) -> Result<(), DbError> {
            panic!("preview committed")
        }
        async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn query_rows(
            &self,
            _: &Cx,
            sql: &str,
            binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            if sql == CatalogQueryId::GetSource.spec().sql {
                return Ok(mock_plain_table_dictionary(
                    CatalogQueryId::ClosureSource.spec().sql,
                    binds,
                )
                .unwrap_or_default());
            }
            if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
                return Ok(rows);
            }
            let verified = [
                CatalogQueryId::DependentsTransitive,
                CatalogQueryId::DependentsTransitiveAllSources,
            ]
            .iter()
            .any(|id| sql == id.spec().sql);
            if !verified
                && ![
                    CatalogQueryId::DependentsTransitiveVisible,
                    CatalogQueryId::DependentsTransitiveVisibleAllSources,
                ]
                .iter()
                .any(|id| sql == id.spec().sql)
            {
                return Ok(Vec::new());
            }
            if self.lost {
                return Err(DbError::ConnectionLost(
                    "dependency read lost the wire".into(),
                ));
            }
            if self.denied || (verified && self.verification_denied) {
                return Err(DbError::Query("ORA-01031: insufficient privileges".into()));
            }
            let OracleBind::String(json) = &binds[0] else {
                panic!("frontier JSON")
            };
            let frontier: Value = serde_json::from_str(json).unwrap();
            let child = frontier[0]["id"] == json!(2);
            let mut rows = Vec::new();
            for (name, kind, id) in [("PKG", "PACKAGE", "1"), ("P_DEP", "PROCEDURE", "2")] {
                if child && id == "1" {
                    continue;
                }
                rows.push(row(&[
                    ("ROW_KIND", "object"),
                    ("OWNER", "APP"),
                    ("NAME", name),
                    ("TYPE", kind),
                    ("OBJECT_ID", id),
                    ("STATUS", "VALID"),
                    ("LAST_DDL_TIME", "2026-10-31T00:00:00"),
                ]));
                rows.push(row(&[
                    ("ROW_KIND", "source"),
                    ("OWNER", "APP"),
                    ("NAME", name),
                    ("TYPE", kind),
                    ("OBJECT_ID", id),
                    ("LINE", "1"),
                    ("TEXT", "source"),
                    ("SOURCE_LINES", "1"),
                    ("SOURCE_LENGTH", "6"),
                ]));
            }
            let mut edge = row(&[
                ("ROW_KIND", "dependency"),
                ("OWNER", "APP"),
                ("NAME", "P_DEP"),
                ("TYPE", "PROCEDURE"),
                ("REFERENCED_OWNER", "APP"),
                ("REFERENCED_NAME", "PKG"),
                ("REFERENCED_TYPE", "PACKAGE"),
                ("DEPENDENCY_TYPE", "HARD"),
            ]);
            edge.columns.push((
                "REFERENCED_LINK_NAME".into(),
                OracleCell::new("VARCHAR2", self.remote.then(|| "REMOTE_DB".into())),
            ));
            edge.columns.push((
                "REFERENCED_OBJECT_ID".into(),
                OracleCell::new("NUMBER", (!self.remote).then(|| "1".into())),
            ));
            rows.push(edge);
            Ok(rows)
        }
    }

    fn dispatcher(denied: bool, remote: bool) -> OracleDispatcher {
        OracleDispatcher::new_with_profile_level(
            Box::new(DependentsConnection {
                denied,
                verification_denied: false,
                remote,
                lost: false,
            }),
            Some("dev".into()),
            ddl_level(),
        )
    }

    #[test]
    fn compile_object_preview_includes_dependents() {
        let preview = dispatcher(false, false)
            .dispatch(
                "oracle_compile_object",
                json!({
                    "owner":"APP","name":"PKG","object_type":"PACKAGE"
                }),
            )
            .expect("compile preview");
        let value = &preview["impact"]["dependents"]["value"];
        assert_eq!(value["nodes"].as_array().unwrap().len(), 1);
        assert_eq!(value["nodes"][0]["object"]["name"], "P_DEP");
        assert_eq!(value["nodes"][0]["depth"], 1);
        assert_eq!(value["predicted_invalid_set"][0]["name"], "P_DEP");
        assert_eq!(value["predicted_invalid_count"], 1);
        assert_eq!(value["prediction_mode"], "LiveSnapshot");
        assert_eq!(value["truncated"], false);
        assert!(preview["confirmation"]["confirm"].is_string());
    }

    #[test]
    fn dependents_no_privilege_unavailable_preserves_preview_confirmation() {
        let dispatcher = dispatcher(true, false);
        let preview = dispatcher
            .dispatch(
                "oracle_compile_object",
                json!({
                    "owner":"APP","name":"PKG","object_type":"PACKAGE"
                }),
            )
            .expect("R36: unavailable observation cannot fail preview");
        assert_eq!(preview["impact"]["dependents"]["status"], "unavailable");
        assert_eq!(preview["impact"]["dependents"]["reason"], "no_privilege");
        assert_eq!(preview["gate_decision"], "allow");
        assert!(preview["confirmation"]["confirm"].is_string());
        assert_eq!(preview["preview"], true);
        assert!(dispatcher.quarantine.lock().unwrap().is_none());
    }

    #[test]
    fn dependents_unverified_visibility_lists_visible_objects_with_unknown_count() {
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(DependentsConnection {
                denied: false,
                verification_denied: true,
                remote: false,
                lost: false,
            }),
            Some("dev".into()),
            ddl_level(),
        );
        let preview = dispatcher
            .dispatch(
                "oracle_compile_object",
                json!({
                    "owner":"APP", "name":"PKG", "object_type":"PACKAGE"
                }),
            )
            .expect("visible dependents preview");
        assert_eq!(preview["impact"]["dependents"]["status"], "estimated");
        let value = &preview["impact"]["dependents"]["value"];
        assert_eq!(value["predicted_invalid_set"][0]["name"], "P_DEP");
        assert_eq!(value.get("predicted_invalid_count"), Some(&Value::Null));
        assert!(
            value["uncertainties"]
                .as_array()
                .unwrap()
                .iter()
                .any(|gap| gap["reason"] == "visibility_unverified")
        );
        assert_eq!(preview["gate_decision"], "allow");
        assert!(preview["confirmation"]["confirm"].is_string());
        assert!(dispatcher.quarantine.lock().unwrap().is_none());
    }

    #[test]
    fn dependents_remote_uncertainty_never_becomes_zero() {
        let preview = dispatcher(false, true)
            .dispatch(
                "oracle_compile_object",
                json!({
                    "owner":"APP","name":"PKG","object_type":"PACKAGE"
                }),
            )
            .unwrap();
        let value = &preview["impact"]["dependents"]["value"];
        assert!(value["predicted_invalid_count"].is_null());
        assert!(!value["uncertainties"].as_array().unwrap().is_empty());
        assert!(
            value["uncertainties"]
                .to_string()
                .contains("remote_dependency")
        );
        assert!(preview["confirmation"]["confirm"].is_string());
    }

    #[test]
    fn dependents_connection_loss_preserves_preview_and_quarantines_wire() {
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(DependentsConnection {
                denied: false,
                verification_denied: false,
                remote: false,
                lost: true,
            }),
            Some("dev".into()),
            ddl_level(),
        );
        let preview = dispatcher
            .dispatch(
                "oracle_compile_object",
                json!({
                    "owner":"APP","name":"PKG","object_type":"PACKAGE"
                }),
            )
            .expect("advisory catalog failure preserves preview");
        assert_eq!(
            preview["impact"]["dependents"]["reason"],
            "catalog_unavailable"
        );
        assert!(preview["confirmation"]["confirm"].is_string());
        assert!(
            dispatcher.quarantine.lock().unwrap().is_some(),
            "failed wire cannot be reused"
        );
    }
    fn unverified_approval_preview() -> Value {
        OracleDispatcher::new_with_profile_level(
            Box::new(DependentsConnection {
                denied: false,
                verification_denied: true,
                remote: false,
                lost: false,
            }),
            Some("dev".into()),
            ddl_level(),
        )
        .dispatch(
            "oracle_compile_object",
            json!({"owner":"APP","name":"PKG","object_type":"PACKAGE"}),
        )
        .unwrap()
    }

    #[test]
    fn unverified_dependents_still_mints_with_observation() {
        let preview = unverified_approval_preview();
        assert!(preview["confirmation"]["confirm"].is_string());
        assert_eq!(preview["impact"]["dependents"]["status"], "estimated");
        assert!(
            preview["impact"]["dependents"]["value"]["uncertainties"]
                .as_array()
                .unwrap()
                .iter()
                .any(|fact| fact["reason"] == "visibility_unverified")
        );
    }

    #[test]
    fn require_impact_refuses_the_same_unverified_dependency_proof() {
        let preview = unverified_approval_preview();
        let facts: oraclemcp_guard::ImpactBindingV1 =
            serde_json::from_value(preview["impact"]["binding"].clone()).unwrap();
        let material = oraclemcp_guard::GrantMaterial::new("strict unit action", &facts).unwrap();
        let refusal = match DecisiveApproval::check(
            &material,
            &facts,
            &ActionKind::CompileObject,
            DecisiveMatrixContext {
                require_impact: true,
                ..Default::default()
            },
        ) {
            Err(error) => error,
            Ok(_) => panic!("strict mode admitted an unverified dependency proof"),
        };
        assert_eq!(refusal.error_class, ErrorClass::ImpactDecisiveUnavailable);
        assert_eq!(
            refusal.impact_decisive.as_ref().unwrap().field,
            "dependents"
        );
        assert_eq!(
            refusal.statement_outcome,
            Some(StatementOutcome::NotStarted)
        );
    }
}

/// Source-changing previews carry the served engine's effect and SAST facts.
#[cfg(feature = "plsql-intelligence")]
mod source_impact_preview {
    use super::*;

    /// ALL_SOURCE keeps no schema on line 1; the patch path re-qualifies it.
    const STORED: [&str; 2] = [
        "FUNCTION F RETURN NUMBER IS n NUMBER;\n",
        "BEGIN SELECT ID INTO n FROM APP.T WHERE ID = 1; RETURN n; END;\n",
    ];

    #[derive(Default)]
    struct SourceConnection {
        stored: Option<Arc<Mutex<Result<String, String>>>>,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for SourceConnection {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }
        async fn close(&self, _: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn ping(&self, _: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn describe(&self, _: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo {
                backend: Some(OracleBackend::RustOracle),
                current_schema: Some("APP".into()),
                session_user: Some("APP".into()),
                ..OracleConnectionInfo::default()
            })
        }
        async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
            panic!("preview executed SQL")
        }
        async fn commit(&self, _: &Cx) -> Result<(), DbError> {
            panic!("preview committed")
        }
        async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn query_rows(
            &self,
            _: &Cx,
            sql: &str,
            binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            let stored = matches!(binds.get(1), Some(OracleBind::String(name)) if name == "F");
            if (sql != CatalogQueryId::GetSource.spec().sql
                && sql != CatalogQueryId::ClosureSource.spec().sql)
                || !stored
            {
                return Ok(mock_approval_count_rows(sql)
                    .or_else(|| mock_plain_table_dictionary(sql, binds))
                    .unwrap_or_default());
            }
            if let Some(source) = &self.stored {
                let source = source.lock().unwrap();
                match source.as_ref() {
                    Ok(source) => {
                        return Ok(vec![semantic_row(&[
                            ("LINE", Some("1")),
                            ("TEXT", Some(source)),
                        ])]);
                    }
                    // The source-impact read can fail independently of the
                    // earlier bounded compile-closure source read.
                    Err(error) if sql == CatalogQueryId::GetSource.spec().sql => {
                        return Err(DbError::ServerQuery(error.clone()));
                    }
                    Err(_) => {}
                }
            }
            Ok(STORED
                .iter()
                .enumerate()
                .map(|(index, text)| OracleRow {
                    columns: vec![
                        (
                            "LINE".into(),
                            OracleCell::new("NUMBER", Some((index + 1).to_string())),
                        ),
                        (
                            "TEXT".into(),
                            OracleCell::new("VARCHAR2", Some((*text).into())),
                        ),
                    ],
                })
                .collect())
        }
    }

    /// Runs on the default test stack: the engine sizes its own thread.
    fn preview(tool: &str, args: Value) -> Result<Value, ErrorEnvelope> {
        OracleDispatcher::new_with_profile_level(
            Box::new(SourceConnection::default()),
            Some("dev".into()),
            ddl_level(),
        )
        .dispatch(tool, args)
    }

    fn effect_names(value: &Value) -> Vec<String> {
        value
            .as_array()
            .unwrap_or_else(|| panic!("effect list expected: {value}"))
            .iter()
            .map(|effect| effect.as_str().unwrap_or_default().to_owned())
            .collect()
    }

    #[test]
    fn complete_source_effect_unknowns_are_bound_and_source_drift_refuses_apply() {
        let source = |value| {
            format!(
                "FUNCTION F RETURN NUMBER IS BEGIN EXECUTE IMMEDIATE 'BEGIN NULL; END;'; RETURN {value}; END;"
            )
        };
        let stored = Arc::new(Mutex::new(Ok(source(1))));
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(SourceConnection {
                stored: Some(Arc::clone(&stored)),
            }),
            Some("dev".into()),
            ddl_level(),
        );
        let args = json!({"owner":"APP","name":"F","object_type":"FUNCTION"});
        let preview = dispatcher
            .dispatch("oracle_compile_object", args.clone())
            .unwrap();
        let effects = &preview["impact"]["effects"];
        assert_eq!(effects["status"], "computed");
        assert!(effect_names(&effects["value"]["before"]).contains(&"Unknown".into()));
        assert_eq!(
            preview["impact"]["binding"]["decisive"]["action_fields"]["source_effects"]["status"],
            "computed"
        );
        let token = preview["confirmation"]["confirm"].as_str().unwrap();
        *stored.lock().unwrap() = Ok(source(2));
        let mut apply = args;
        apply["execute"] = json!(true);
        apply["confirmation_token"] = json!(token);
        let error = dispatcher
            .dispatch("oracle_compile_object", apply)
            .unwrap_err();
        assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        // SourceConnection panics at every candidate execute or commit seam.
    }

    #[test]
    fn unavailable_source_effect_producer_refuses_confirmation() {
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(SourceConnection {
                stored: Some(Arc::new(Mutex::new(Err(
                    "ORA-01031: stored source unavailable".into(),
                )))),
            }),
            Some("dev".into()),
            ddl_level(),
        );
        let error = dispatcher
            .dispatch(
                "oracle_compile_object",
                json!({"owner":"APP","name":"F","object_type":"FUNCTION"}),
            )
            .unwrap_err();
        assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
        assert_eq!(
            error.impact_decisive.as_ref().unwrap().field,
            "source_effects"
        );
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    }

    #[test]
    fn patch_source_preview_reports_engine_effect_diff() {
        let preview = preview(
            "oracle_patch_source",
            json!({
                "owner":"APP","name":"F","object_type":"FUNCTION",
                "old_text":"RETURN n; END;",
                "new_text":"INSERT INTO APP.T (ID) VALUES (2); RETURN n; END;",
            }),
        )
        .expect("patch preview");
        let effects = &preview["impact"]["effects"];
        assert_eq!(effects["status"], "computed", "{effects}");
        assert_eq!(
            effect_names(&effects["value"]["before"]),
            ["ReadDb", "Unknown"],
            "{effects}"
        );
        assert_eq!(
            effect_names(&effects["value"]["after"]),
            ["ReadDb", "Dml", "Unknown"]
        );
        for side in ["before", "after"] {
            assert_eq!(
                effects["value"]["observations"][side],
                json!([
                    {"kind":"unbound_sql_name","routine":"APP.F","identifier":"ID"}
                ])
            );
        }
        assert_eq!(effect_names(&effects["value"]["added"]), ["Dml"]);
        assert!(effects["value"]["engine_version"].is_string());
        assert_eq!(
            effects["value"]["ruleset_digest"].as_str().unwrap().len(),
            64
        );
        assert_eq!(preview["impact"]["sast"]["status"], "estimated");
        assert!(preview["confirmation"]["confirm"].is_string());
    }

    #[test]
    fn no_preview_reports_engine_not_wired() {
        let candidate = "CREATE OR REPLACE FUNCTION APP.F RETURN NUMBER IS BEGIN EXECUTE IMMEDIATE 'BEGIN NULL; END;'; RETURN 1; END;";
        let new_unit = "CREATE OR REPLACE PROCEDURE APP.NEW_P IS BEGIN NULL; END;";
        for (tool, args) in [
            (
                "oracle_compile_object",
                json!({"owner":"APP","name":"F","object_type":"FUNCTION"}),
            ),
            (
                "oracle_create_or_replace",
                json!({"source_code": candidate}),
            ),
            ("oracle_create_or_replace", json!({"source_code": new_unit})),
            ("oracle_preview_sql", json!({"sql": candidate})),
            ("deploy_ddl", json!({"ddl": candidate})),
            (
                "oracle_patch_source",
                json!({
                    "owner":"APP","name":"F","object_type":"FUNCTION",
                    "old_text":"WHERE ID = 1","new_text":"WHERE ID = 3",
                }),
            ),
        ] {
            let preview = preview(tool, args)
                .unwrap_or_else(|error| panic!("{tool} preview: {}", error.message));
            let impact = &preview["impact"];
            assert!(
                !impact.to_string().contains("engine_not_wired"),
                "{tool}: {impact}"
            );
            for field in ["effects", "sast"] {
                assert_ne!(
                    impact[field]["reason"], "not_wired",
                    "{tool} {field}: {impact}"
                );
            }
            assert_eq!(impact["effects"]["status"], "computed", "{tool}: {impact}");
        }
    }

    #[test]
    fn routine_call_previews_report_served_call_effects() {
        // An anonymous block may call anything the parser cannot see.
        let block = preview("oracle_preview_sql", json!({"sql":"BEGIN APP.P; END;"}))
            .expect("block preview");
        let effects = &block["impact"]["effects"];
        assert_eq!(effects["status"], "computed", "{effects}");
        assert_eq!(effects["value"]["kind"], "routine_calls");
        assert_eq!(
            effect_names(&effects["value"]["after"]),
            ["Unknown"],
            "{effects}"
        );
        assert!(
            !effects["value"]["unknown_reasons"]["after"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(block["impact"]["sast"]["reason"], "no_source");
        // A statement that calls no routine has no effect field.
        let update = preview(
            "oracle_preview_sql",
            json!({"sql":"UPDATE APP.T SET ID = 2 WHERE ID = 1","commit":true}),
        )
        .expect("update preview");
        assert_eq!(
            update["impact"]["effects"],
            json!({"status":"not_applicable","reason":"no_source"})
        );
    }

    #[test]
    fn source_previews_keep_their_unit_specific_sides() {
        // Recompiling changes no source: effects of the stored unit, no SAST.
        let compile = preview(
            "oracle_compile_object",
            json!({"owner":"APP","name":"F","object_type":"FUNCTION"}),
        )
        .unwrap();
        let effects = &compile["impact"]["effects"]["value"];
        assert_eq!(effects["before"], effects["after"], "{effects}");
        assert!(effect_names(&effects["added"]).is_empty());
        assert_eq!(compile["impact"]["sast"]["reason"], "no_source");
        // A unit that does not exist yet has no stored side.
        let new = preview(
            "oracle_create_or_replace",
            json!({"source_code":"CREATE OR REPLACE PROCEDURE APP.NEW_P IS BEGIN NULL; END;"}),
        )
        .unwrap();
        let effects = &new["impact"]["effects"]["value"];
        assert_eq!(effects["before_status"], "no_stored_source", "{effects}");
        assert!(effects["before"].is_null());
        // An unmapped construct is Unknown in `after`, never no effect.
        let dynamic = preview(
                "oracle_preview_sql",
                json!({"sql":"CREATE OR REPLACE FUNCTION APP.F(s VARCHAR2) RETURN NUMBER IS BEGIN EXECUTE IMMEDIATE s; RETURN 1; END;"}),
            )
            .unwrap();
        let after = effect_names(&dynamic["impact"]["effects"]["value"]["after"]);
        assert!(after.iter().any(|effect| effect == "Unknown"), "{after:?}");
    }
}

#[test]
fn query_cost_override_can_only_lower_profile_ceiling() {
    let args: QueryArgs = serde_json::from_value(json!({
        "sql": "SELECT 1 FROM dual",
        "max_query_cost": 75
    }))
    .expect("query args parse");

    assert_eq!(args.max_query_cost, Some(75));
    assert_eq!(
        effective_query_cost_limit(Some(50), args.max_query_cost),
        Some(50)
    );
    assert_eq!(effective_query_cost_limit(Some(50), Some(25)), Some(25));
    assert_eq!(effective_query_cost_limit(Some(50), None), Some(50));
    assert_eq!(effective_query_cost_limit(None, Some(25)), Some(25));
    assert_eq!(effective_query_cost_limit(None, None), None);
}

/// QA85: a multi-round-trip health request inherits one absolute deadline and
/// one shared quota handle. Later subchecks cannot get a fresh allowance merely
/// because they issue a separate database call.
mod qa85_shared_health_budget {
    use super::*;

    #[derive(Default)]
    struct BudgetTrackingState {
        request_deadline: Mutex<Option<Time>>,
        request_quota: Mutex<Option<DbRequestQuota>>,
        observed_deadlines: Mutex<Vec<Time>>,
        observed_quotas: Mutex<Vec<DbRequestQuota>>,
        remaining_before_query: Mutex<Vec<u32>>,
        query_attempts: AtomicUsize,
        query_completions: AtomicUsize,
    }

    struct BudgetTrackingHealthMock {
        state: Arc<BudgetTrackingState>,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for BudgetTrackingHealthMock {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }

        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo::default())
        }

        async fn query_rows(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            self.state.query_attempts.fetch_add(1, Ordering::SeqCst);
            let deadline = self
                .state
                .request_deadline
                .lock()
                .expect("request deadline mutex")
                .expect("dispatch installed an absolute request deadline");
            let quota = self
                .state
                .request_quota
                .lock()
                .expect("request quota mutex")
                .clone()
                .expect("dispatch installed a shared request quota");
            self.state
                .observed_deadlines
                .lock()
                .expect("observed deadlines mutex")
                .push(deadline);
            self.state
                .remaining_before_query
                .lock()
                .expect("remaining quota mutex")
                .push(quota.polls_remaining());
            self.state
                .observed_quotas
                .lock()
                .expect("observed quotas mutex")
                .push(quota.clone());
            quota.consume_checkpoint("qa85 health database round trip")?;
            self.state.query_completions.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }

        async fn execute(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            Ok(0)
        }

        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        fn request_deadline(&self, _cx: &Cx) -> Result<Option<Time>, DbError> {
            Ok(*self
                .state
                .request_deadline
                .lock()
                .expect("request deadline mutex"))
        }

        fn set_request_deadline(&self, _cx: &Cx, deadline: Option<Time>) -> Result<(), DbError> {
            *self
                .state
                .request_deadline
                .lock()
                .expect("request deadline mutex") = deadline;
            Ok(())
        }

        fn request_quota(&self, _cx: &Cx) -> Result<Option<DbRequestQuota>, DbError> {
            Ok(self
                .state
                .request_quota
                .lock()
                .expect("request quota mutex")
                .clone())
        }

        fn set_request_quota(
            &self,
            _cx: &Cx,
            quota: Option<DbRequestQuota>,
        ) -> Result<(), DbError> {
            *self
                .state
                .request_quota
                .lock()
                .expect("request quota mutex") = quota;
            Ok(())
        }
    }

    #[test]
    fn health_subchecks_share_one_installed_deadline_and_exhaust_one_quota() {
        let state = Arc::new(BudgetTrackingState::default());
        let dispatcher = OracleDispatcher::new_with_profile(
            Box::new(BudgetTrackingHealthMock {
                state: Arc::clone(&state),
            }),
            Some("dev".to_owned()),
        );
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds");
        let outcome = runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            let admitted_at = cx.now();
            let caller_budget = asupersync::Budget::new()
                .with_timeout(admitted_at, Duration::from_secs(30))
                .with_poll_quota(8);
            let request_budget = RequestBudget::from_budget_at(admitted_at, caller_budget);
            let context = DispatchContext::default()
                .with_admitted_at(admitted_at)
                .with_caller_budget(caller_budget)
                .with_request_budget(&request_budget);
            ToolDispatch::dispatch(
                &dispatcher,
                &cx,
                context,
                "oracle_db_health",
                json!({ "health_type": "all" }),
            )
            .await
        });

        match outcome {
            Outcome::Err(error) => assert_eq!(error.error_class, ErrorClass::Timeout),
            other => panic!("shared quota exhaustion must stop health dispatch: {other:?}"),
        }
        assert_eq!(
            state.query_attempts.load(Ordering::SeqCst),
            4,
            "remaining quota observations: {:?}",
            *state
                .remaining_before_query
                .lock()
                .expect("remaining quota mutex")
        );
        assert_eq!(state.query_completions.load(Ordering::SeqCst), 3);
        assert_eq!(
            state
                .remaining_before_query
                .lock()
                .expect("remaining quota mutex")
                .as_slice(),
            &[3, 2, 1, 0],
            "each database round trip consumes the same request allowance"
        );
        let deadlines = state
            .observed_deadlines
            .lock()
            .expect("observed deadlines mutex");
        assert_eq!(deadlines.len(), 4);
        assert!(deadlines.windows(2).all(|pair| pair[0] == pair[1]));
        drop(deadlines);
        let quotas = state.observed_quotas.lock().expect("observed quotas mutex");
        assert_eq!(quotas.len(), 4);
        assert!(quotas.windows(2).all(|pair| pair[0].ptr_eq(&pair[1])));
        drop(quotas);
        assert_eq!(
            *state
                .request_deadline
                .lock()
                .expect("request deadline mutex"),
            None,
            "dispatch restores the connection-scoped deadline"
        );
        assert!(
            state
                .request_quota
                .lock()
                .expect("request quota mutex")
                .is_none(),
            "dispatch restores the connection-scoped quota"
        );
    }
}

/// QA97: health-query failures remain truthful at the served dispatcher
/// boundary. This module is intentionally isolated so concurrent QA85 timeout
/// tests do not share fixtures or edit the same production paths.
mod qa97_health_failure_boundaries {
    use super::*;
    use std::sync::Arc;

    #[derive(Clone, Copy)]
    enum FailureMode {
        Ordinary,
        Uncertain,
    }

    struct HealthFailureMock {
        mode: FailureMode,
        query_count: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for HealthFailureMock {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }

        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            Ok(OracleConnectionInfo {
                current_schema: Some("APP".to_owned()),
                ..Default::default()
            })
        }

        async fn query_rows(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            self.query_count.fetch_add(1, Ordering::SeqCst);
            match self.mode {
                FailureMode::Ordinary => Err(DbError::Query(
                    "ORA-00904: invalid identifier; password=never-render-this".to_owned(),
                )),
                FailureMode::Uncertain => Err(DbError::Cancelled(
                    "health query cancelled at the database boundary".to_owned(),
                )),
            }
        }

        async fn execute(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            Ok(0)
        }

        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
    }

    fn dispatcher(mode: FailureMode, query_count: Arc<AtomicUsize>) -> OracleDispatcher {
        OracleDispatcher::new_switchable(
            Box::new(HealthFailureMock { mode, query_count }),
            Some("dev".to_owned()),
            read_write_level(),
            Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
        )
    }

    #[test]
    fn ordinary_health_failure_is_reported_failed_and_secret_safe() {
        let query_count = Arc::new(AtomicUsize::new(0));
        let out = dispatcher(FailureMode::Ordinary, Arc::clone(&query_count))
            .dispatch(
                "oracle_db_health",
                json!({ "health_type": "invalid_objects" }),
            )
            .expect("ordinary diagnostic failure remains an in-band health report");

        assert_eq!(out["checks_run"], json!([]));
        assert_eq!(out["checks_skipped"], json!([]));
        assert_eq!(out["checks_failed"], json!(["invalid_objects"]));
        assert_eq!(out["findings"][0]["detail"]["status"], json!("failed"));
        assert_eq!(
            out["findings"][0]["detail"]["error_class"],
            json!("INTERNAL")
        );
        assert_eq!(out["findings"][0]["detail"]["ora_code"], json!(904));
        let rendered = out.to_string();
        assert!(!rendered.contains("never-render-this"), "{rendered}");
        assert!(!rendered.contains("password="), "{rendered}");
        assert_eq!(
            query_count.load(Ordering::SeqCst),
            1,
            "an ordinary SQL regression must not trigger an ALL_* fallback"
        );
    }

    #[test]
    fn uncertain_health_failure_quarantines_and_refuses_subsequent_dispatch() {
        let query_count = Arc::new(AtomicUsize::new(0));
        let dispatcher = dispatcher(FailureMode::Uncertain, Arc::clone(&query_count));

        let first = dispatcher
            .dispatch(
                "oracle_db_health",
                json!({ "health_type": "invalid_objects" }),
            )
            .expect_err("uncertain health failure must propagate");
        assert_eq!(first.error_class, ErrorClass::Timeout);
        assert_eq!(query_count.load(Ordering::SeqCst), 1);

        let second = dispatcher
            .dispatch(
                "oracle_db_health",
                json!({ "health_type": "invalid_objects" }),
            )
            .expect_err("quarantined connection must refuse later work");
        assert_eq!(second.error_class, ErrorClass::RuntimeStateRequired);
        assert!(second.message.contains("quarantined"), "{}", second.message);
        assert_eq!(
            query_count.load(Ordering::SeqCst),
            1,
            "subsequent refusal must happen before another Oracle query"
        );
    }
}

/// QA106: uncertain read failures obey physical-session ownership. Retained
/// primary sessions are quarantined before they can be reused; stateless read
/// workers own their checkout lifecycle and therefore do not poison the
/// dispatcher's unrelated primary session.
mod qa106_uncertain_read_ownership;

/// QA107: best-effort connection metadata may degrade ordinary adapter or
/// privilege failures, but it must never hide cancellation/connection loss on
/// a retained session. Connection diagnostics report that uncertainty in-band
/// and quarantine the retained session; uncertain switch candidates are never
/// installed.
mod qa107_describe_uncertainty {
    use super::*;
    use std::sync::Arc;

    struct UncertainDescribeMock {
        describe_calls: Arc<AtomicUsize>,
        query_calls: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for UncertainDescribeMock {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }

        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            self.describe_calls.fetch_add(1, Ordering::SeqCst);
            Err(DbError::Cancelled(
                "injected uncertain describe boundary".to_owned(),
            ))
        }

        async fn query_rows(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            self.query_calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![OracleRow {
                columns: vec![(
                    "VALUE".to_owned(),
                    OracleCell::new("NUMBER", Some("1".to_owned())),
                )],
            }])
        }

        async fn execute(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            Ok(0)
        }

        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }

        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            Ok(())
        }
    }

    #[test]
    fn uncertain_connection_info_reports_disconnected_and_quarantines_before_reuse() {
        let describe_calls = Arc::new(AtomicUsize::new(0));
        let query_calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = OracleDispatcher::new_with_profile(
            Box::new(UncertainDescribeMock {
                describe_calls: Arc::clone(&describe_calls),
                query_calls: Arc::clone(&query_calls),
            }),
            Some("dev".to_owned()),
        );

        let first = dispatcher
            .dispatch("oracle_connection_info", json!({}))
            .expect("connection diagnostics render uncertain metadata as an in-band report");
        assert_eq!(first["connected"], json!(false));
        assert_eq!(first["connection"], Value::Null);
        assert_eq!(first["connection_error"]["error_class"], json!("TIMEOUT"));
        assert!(
            first["connection_error"]["next_steps"]
                .as_array()
                .is_some_and(|steps| !steps.is_empty()),
            "uncertain metadata must retain structured recovery guidance: {first}"
        );
        assert_eq!(describe_calls.load(Ordering::SeqCst), 1);
        let quarantine = dispatcher
            .connection_quarantine()
            .expect("quarantine lock")
            .expect("retained primary describe quarantines uncertainty");
        assert_eq!(quarantine.outcome, AuditOutcome::UnknownDiscarded);

        let retry = dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect_err("quarantined primary must refuse later work");
        assert_eq!(retry.error_class, ErrorClass::RuntimeStateRequired);
        assert_eq!(
            query_calls.load(Ordering::SeqCst),
            0,
            "retry refusal must precede database I/O"
        );
    }

    #[test]
    fn uncertain_switch_candidate_is_dropped_without_poisoning_active_session() {
        let candidate_describes = Arc::new(AtomicUsize::new(0));
        let candidate_queries = Arc::new(AtomicUsize::new(0));
        let connector_describes = Arc::clone(&candidate_describes);
        let connector_queries = Arc::clone(&candidate_queries);
        let dispatcher = OracleDispatcher::new_switchable(
            Box::new(OneRowMock),
            Some("dev".to_owned()),
            default_read_only_level(),
            Arc::new(move |_cx, _profile| {
                let describe_calls = Arc::clone(&connector_describes);
                let query_calls = Arc::clone(&connector_queries);
                Box::pin(async move {
                    Ok(session_bundle(UncertainDescribeMock {
                        describe_calls,
                        query_calls,
                    }))
                })
            }),
        );

        let error = dispatcher
            .dispatch("oracle_switch_profile", json!({ "profile": "uncertain" }))
            .expect_err("uncertain candidate metadata must abort the switch");
        assert_eq!(error.error_class, ErrorClass::Timeout);
        assert_eq!(candidate_describes.load(Ordering::SeqCst), 1);
        assert_eq!(candidate_queries.load(Ordering::SeqCst), 0);
        assert!(
            dispatcher
                .connection_quarantine()
                .expect("quarantine lock")
                .is_none(),
            "candidate uncertainty must not poison the unrelated active primary"
        );

        let current = dispatcher
            .dispatch("oracle_connection_info", json!({}))
            .expect("active session remains usable after candidate rejection");
        assert_eq!(current["active_profile"], json!("dev"));
        assert_eq!(current["connected"], json!(true));
        dispatcher
            .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
            .expect("active primary still serves reads");
    }
}

// ===========================================================================
// Arc I — the reversible workspace (bead oraclemcp-epic-09x-alien-6sj8.11.1).
//
// `oracle_checkpoint` = SAVEPOINT, `oracle_undo_to` = ROLLBACK TO SAVEPOINT, and
// `oracle_execute hold=true` leaves DML pending between the two. The tests below
// pin both halves of the contract: the undo stack behaves as an agent expects,
// and no path through the open workspace can commit held work.
// ===========================================================================

/// Every statement the pinned session actually saw, in order.
fn executed_statements(state: &ExecState) -> Vec<String> {
    state
        .executed
        .lock()
        .expect("exec mutex")
        .iter()
        .map(|(sql, _)| sql.clone())
        .collect()
}

fn workspace_dispatcher(state: &Arc<ExecState>) -> OracleDispatcher {
    OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(state))),
        Some("dev".to_owned()),
        read_write_level(),
    )
}

/// The bead's acceptance path: checkpoint → exploratory DML → undo. The DML must
/// stay pending (no COMMIT, no ROLLBACK) between the two, or there would be
/// nothing for the undo to restore.
#[test]
fn checkpoint_then_held_dml_then_undo_walks_the_transaction_back() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);

    let checkpoint = dispatcher
        .dispatch("oracle_checkpoint", json!({ "name": "before_change" }))
        .expect("checkpoint opens the workspace");
    assert_eq!(checkpoint["checkpoint"], json!("BEFORE_CHANGE"));
    assert_eq!(checkpoint["statement"], json!("SAVEPOINT BEFORE_CHANGE"));
    assert_eq!(checkpoint["workspace"]["open"], json!(true));
    assert_eq!(checkpoint["workspace"]["held_statements"], json!(0));

    let held_sql = "UPDATE employees SET salary = salary * 2 WHERE employee_id = :1";
    let held_confirm = preview_hold_confirm(&dispatcher, held_sql, json!([100]));

    let held = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": "UPDATE employees SET salary = salary * 2 WHERE employee_id = :1",
                "binds": [100],
                "hold": true,
                "confirm": held_confirm,
            }),
        )
        .expect("reversible DML is held inside the workspace");
    assert_eq!(held["executed"], json!(true));
    assert_eq!(held["held"], json!(true));
    assert_eq!(held["committed"], json!(false));
    assert_eq!(
        held["rolled_back"],
        json!(false),
        "a held statement must NOT be rolled back — that is what makes it undoable later"
    );
    assert_eq!(held["workspace"]["held_statements"], json!(1));
    assert_eq!(
        state.commits.load(Ordering::SeqCst),
        0,
        "holding never commits"
    );
    assert_eq!(
        state.rollbacks.load(Ordering::SeqCst),
        0,
        "holding must not end the transaction, or the savepoint would be erased"
    );

    let undo = dispatcher
        .dispatch("oracle_undo_to", json!({ "name": "before_change" }))
        .expect("undo restores the checkpoint");
    assert_eq!(undo["undone_to"], json!("BEFORE_CHANGE"));
    assert_eq!(
        undo["statement"],
        json!("ROLLBACK TO SAVEPOINT BEFORE_CHANGE")
    );
    assert_eq!(undo["discarded_statements"], json!(1));
    assert_eq!(undo["released_checkpoints"], json!([]));
    assert_eq!(
        undo["workspace"]["held_statements"],
        json!(0),
        "the held statement is gone"
    );
    assert_eq!(
        undo["workspace"]["open"],
        json!(true),
        "Oracle keeps the savepoint it rolled back to, so the workspace stays open"
    );

    // The DML carries the usual per-statement audit marker; the two
    // transaction-control statements are server-generated and are exactly the
    // fixed templates. The undo is a native *partial* rollback — the workspace
    // never issues a transaction-wide one.
    assert_eq!(
        executed_statements(&state),
        vec![
            "SAVEPOINT BEFORE_CHANGE".to_owned(),
            "/* oraclemcp llm=oraclemcp profile=dev tool=oracle_execute */ \
             UPDATE employees SET salary = salary * 2 WHERE employee_id = :1"
                .to_owned(),
            "ROLLBACK TO SAVEPOINT BEFORE_CHANGE".to_owned(),
        ],
    );
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(
        state.rollbacks.load(Ordering::SeqCst),
        0,
        "ROLLBACK TO SAVEPOINT is a statement, never a transaction-ending conn.rollback()"
    );
}

/// The stack is labeled-linear: undoing to an earlier checkpoint releases every
/// checkpoint Oracle erases with it.
#[test]
fn undo_releases_the_checkpoints_oracle_erases() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    let dml = "DELETE FROM staging WHERE id = :1";

    for name in ["first", "second"] {
        dispatcher
            .dispatch("oracle_checkpoint", json!({ "name": name }))
            .expect("checkpoint opens");
        let confirm = preview_hold_confirm(&dispatcher, dml, json!([1]));
        dispatcher
            .dispatch(
                "oracle_execute",
                json!({ "sql": dml, "binds": [1], "hold": true, "confirm": confirm }),
            )
            .expect("held DML");
    }

    let undo = dispatcher
        .dispatch("oracle_undo_to", json!({ "name": "FIRST" }))
        .expect("undo to the first checkpoint");
    assert_eq!(undo["discarded_statements"], json!(2));
    assert_eq!(undo["released_checkpoints"], json!(["SECOND"]));
    assert_eq!(undo["workspace"]["checkpoints"], json!(["FIRST"]));
    assert_eq!(undo["workspace"]["held_statements"], json!(0));
}

/// A read inside the workspace observes the held work in the same transaction
/// and must not end it.
#[test]
fn reads_coexist_with_held_work_without_ending_the_transaction() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    dispatcher
        .dispatch("oracle_checkpoint", json!({ "name": "cp" }))
        .expect("checkpoint");
    let confirm = preview_hold_confirm(&dispatcher, "UPDATE t SET c = 1", json!([]));
    dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "UPDATE t SET c = 1", "hold": true, "confirm": confirm }),
        )
        .expect("held DML");

    dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT c FROM t" }))
        .expect("a read at READ_WRITE inspects the uncommitted change");

    assert_eq!(
        state.rollbacks.load(Ordering::SeqCst),
        0,
        "the read-only backstop must not arm at READ_WRITE and roll the held work away"
    );
    let undo = dispatcher
        .dispatch("oracle_undo_to", json!({ "name": "cp" }))
        .expect("the workspace survived the read");
    assert_eq!(undo["discarded_statements"], json!(1));
}

/// The load-bearing safety property. A COMMIT is transaction-wide: if a held,
/// ungranted statement could ride another statement's commit, the "never
/// auto-commit DML" invariant would be defeated by the transaction rather than
/// by a classifier gap. Every committing path must refuse while work is held —
/// and refuse *before* consuming the agent's single-use grant.
#[test]
fn an_open_workspace_refuses_every_committing_path() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        ddl_level(),
    );
    dispatcher
        .dispatch("oracle_checkpoint", json!({ "name": "cp" }))
        .expect("checkpoint");
    let held_confirm = preview_hold_confirm(&dispatcher, "DELETE FROM audit_log", json!([]));
    dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "DELETE FROM audit_log", "hold": true, "confirm": held_confirm }),
        )
        .expect("held DML");
    let baseline = executed_statements(&state).len();

    let commit_sql = "UPDATE settings SET v = 1 WHERE k = 'x'";
    let confirm = preview_confirm(&dispatcher, commit_sql);
    let refused = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": commit_sql, "commit": true, "confirm": confirm.clone() }),
        )
        .expect_err("a commit would persist the held DELETE without a grant");
    assert_eq!(refused.error_class, ErrorClass::PolicyDenied);
    assert_eq!(refused.suggested_tool.as_deref(), Some("oracle_undo_to"));

    // Oracle commits DDL implicitly, so it is the same hole by another door.
    let ddl_refused = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "CREATE TABLE t (id NUMBER)", "commit": true }),
        )
        .expect_err("implicitly-committing DDL is refused too");
    assert_eq!(ddl_refused.error_class, ErrorClass::PolicyDenied);

    assert_eq!(
        state.commits.load(Ordering::SeqCst),
        0,
        "nothing was committed"
    );
    assert_eq!(
        executed_statements(&state).len(),
        baseline,
        "a refused commit never reaches the database"
    );

    // The refusal came before the grant was consumed, so once the workspace is
    // discarded the very same confirmation still works.
    let discard = dispatcher
        .dispatch("oracle_undo_to", json!({}))
        .expect("undo with no name discards the workspace");
    assert_eq!(discard["statement"], json!("ROLLBACK"));
    assert_eq!(discard["undone_to"], Value::Null);
    assert_eq!(discard["discarded_statements"], json!(1));
    assert_eq!(discard["workspace"]["open"], json!(false));

    let committed = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": commit_sql, "commit": true, "confirm": confirm }),
        )
        .expect("the unspent grant still commits on a closed workspace");
    assert_eq!(committed["committed"], json!(true));
    assert_eq!(state.commits.load(Ordering::SeqCst), 1);
}

/// EXPLAIN uses a savepoint and preserves held work; flashback reads that reset
/// the transaction are refused while an agent has uncommitted work.
#[test]
fn an_open_workspace_refuses_the_paths_that_reset_the_transaction() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    dispatcher
        .dispatch("oracle_checkpoint", json!({ "name": "cp" }))
        .expect("checkpoint");

    let held_confirm = preview_hold_confirm(&dispatcher, "DELETE FROM audit_log", json!([]));
    dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "DELETE FROM audit_log", "hold": true, "confirm": held_confirm }),
        )
        .expect("held DML");

    let explained = dispatcher
        .dispatch(
            "oracle_explain_plan",
            json!({ "sql": "SELECT 1 FROM dual", "allow_plan_table_write": true }),
        )
        .expect("savepoint-scoped EXPLAIN preserves the open workspace");
    assert_eq!(explained["diagnostic_write"]["rolled_back"], json!(true));
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);

    for (tool, args) in [
        (
            "oracle_query",
            json!({ "sql": "SELECT 1 FROM dual", "as_of": { "scn": 42 } }),
        ),
        (
            "oracle_diff",
            json!({ "sql": "SELECT 1 FROM dual", "scn_a": 1, "scn_b": 2 }),
        ),
    ] {
        let error = dispatcher
            .dispatch(tool, args)
            .expect_err("{tool} rolls the transaction back and must refuse while work is held");
        assert_eq!(error.error_class, ErrorClass::PolicyDenied, "{tool}");
        assert_eq!(
            error.suggested_tool.as_deref(),
            Some("oracle_undo_to"),
            "{tool}"
        );
    }
    let undo = dispatcher
        .dispatch("oracle_undo_to", json!({}))
        .expect("held work remains available to undo after EXPLAIN");
    assert_eq!(undo["discarded_statements"], json!(1));
    assert_eq!(undo["workspace"]["open"], json!(false));
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

/// `hold` only means something for a statement a checkpoint can actually undo.
#[test]
fn hold_refuses_everything_a_checkpoint_could_not_undo() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        ddl_level(),
    );

    // No checkpoint yet: there is nothing to undo back to.
    let no_workspace = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "UPDATE t SET c = 1", "hold": true }),
        )
        .expect_err("hold without a checkpoint is refused");
    assert_eq!(no_workspace.error_class, ErrorClass::InvalidArguments);
    assert_eq!(
        no_workspace.suggested_tool.as_deref(),
        Some("oracle_checkpoint")
    );

    dispatcher
        .dispatch("oracle_checkpoint", json!({ "name": "cp" }))
        .expect("checkpoint");
    let baseline = executed_statements(&state).len();

    for (sql, why) in [
        (
            "CREATE TABLE t (id NUMBER)",
            "DDL: Oracle commits it implicitly, so no savepoint could undo it",
        ),
        (
            "INSERT INTO orders (id) VALUES (app_seq.NEXTVAL)",
            "the sequence advance escapes rollback",
        ),
    ] {
        let error = dispatcher
            .dispatch("oracle_execute", json!({ "sql": sql, "hold": true }))
            .expect_err(why);
        assert_eq!(error.error_class, ErrorClass::InvalidArguments, "{why}");
    }

    let both = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "UPDATE t SET c = 1", "hold": true, "commit": true }),
        )
        .expect_err("hold and commit are opposites");
    assert_eq!(both.error_class, ErrorClass::InvalidArguments);

    assert_eq!(
        executed_statements(&state).len(),
        baseline,
        "every hold refusal happens before any database I/O"
    );
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

/// The savepoint name is interpolated (Oracle has no bind for it), so the
/// allowlist is the injection boundary and must hold before any I/O.
#[test]
fn checkpoint_names_are_validated_before_any_database_io() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);

    for name in [
        "sp; DROP TABLE employees",
        "sp' OR '1'='1",
        "\"sp\"",
        "sp\nCOMMIT",
        "1sp",
        "",
    ] {
        let error = dispatcher
            .dispatch("oracle_checkpoint", json!({ "name": name }))
            .expect_err("an unsafe checkpoint name must never reach Oracle");
        assert_eq!(error.error_class, ErrorClass::InvalidArguments, "{name:?}");
    }
    assert!(
        executed_statements(&state).is_empty(),
        "a refused name issues no statement at all"
    );

    // Names are Oracle identifiers: case-insensitive, so the same checkpoint.
    dispatcher
        .dispatch("oracle_checkpoint", json!({ "name": "cp" }))
        .expect("checkpoint");
    let duplicate = dispatcher
        .dispatch("oracle_checkpoint", json!({ "name": "CP" }))
        .expect_err("re-establishing a live name would move it above the work it protects");
    assert_eq!(duplicate.error_class, ErrorClass::InvalidArguments);

    let unknown = dispatcher
        .dispatch("oracle_undo_to", json!({ "name": "never_taken" }))
        .expect_err("undoing to an unknown checkpoint is refused");
    assert_eq!(unknown.error_class, ErrorClass::InvalidArguments);
    assert_eq!(
        executed_statements(&state),
        vec!["SAVEPOINT CP".to_owned()],
        "only the one accepted checkpoint reached the database"
    );
}

/// The workspace is a write surface; a READ_ONLY session (or a `protected`
/// profile that can never leave it) cannot open one.
#[test]
fn the_workspace_needs_read_write() {
    let state = Arc::new(ExecState::default());
    let read_only = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
    );
    let error = read_only
        .dispatch("oracle_checkpoint", json!({ "name": "cp" }))
        .expect_err("an un-elevated session cannot open the workspace");
    assert_eq!(error.error_class, ErrorClass::OperatingLevelTooLow);
    assert_eq!(
        error.suggested_tool.as_deref(),
        Some("oracle_set_session_level")
    );

    let protected = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("prod".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadOnly, true),
    );
    let pinned = protected
        .dispatch("oracle_checkpoint", json!({ "name": "cp" }))
        .expect_err("a protected profile is pinned at READ_ONLY");
    assert_eq!(pinned.error_class, ErrorClass::OperatingLevelTooLow);
    assert!(
        pinned.message.contains("cannot be raised"),
        "the refusal must say the ceiling is immutable: {}",
        pinned.message
    );
    assert!(executed_statements(&state).is_empty());
}

/// Dropping back to READ_ONLY re-arms the read-only backstop, and arming rolls
/// the transaction back — which erases the savepoints. The workspace must not
/// keep claiming checkpoints Oracle no longer has.
#[test]
fn returning_to_read_only_discards_the_workspace_with_the_transaction() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    dispatcher
        .dispatch("oracle_checkpoint", json!({ "name": "cp" }))
        .expect("checkpoint");
    let confirm = preview_hold_confirm(&dispatcher, "UPDATE t SET c = 1", json!([]));
    dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "UPDATE t SET c = 1", "hold": true, "confirm": confirm }),
        )
        .expect("held DML");

    dispatcher
        .dispatch("disable_writes", json!({}))
        .expect("drop back to READ_ONLY");
    dispatcher
        .dispatch("oracle_query", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect("the next read re-arms the backstop");

    assert!(
        executed_statements(&state).contains(&SET_TRANSACTION_READ_ONLY.to_owned()),
        "the backstop re-armed: {:?}",
        executed_statements(&state)
    );
    assert_eq!(
        state.rollbacks.load(Ordering::SeqCst),
        1,
        "arming rolled the transaction back, discarding the held work"
    );

    let gone = dispatcher
        .dispatch("oracle_undo_to", json!({ "name": "cp" }))
        .expect_err("the savepoint went with the transaction");
    assert!(
        gone.next_steps.iter().any(|step| step.contains("closed")),
        "the agent must be told the workspace closed, not silently see an empty stack: {:?}",
        gone.next_steps
    );
}

// ---------------------------------------------------------------------------
// Arc H / H2 — cross-database `oracle_diff`.
//
// Federation adds reach, never admission surface: every guard the caller would
// meet walking to a second database through `oracle_switch_profile` is met by a
// cross-database diff too. These tests pin that, and pin the one answer the tool
// must never give — a confident "no differences" it cannot actually prove.
// ---------------------------------------------------------------------------

/// One database in a synthetic two-profile fleet.
struct FleetMock {
    /// `(ID, VAL)` rows this database returns for the compared SELECT.
    rows: Vec<(&'static str, &'static str)>,
    /// When false, the compared object is absent from this database's catalog,
    /// so the statement cannot be proven read-only *here*.
    resolves: bool,
    counts: Arc<TouchCounts>,
}

impl FleetMock {
    fn new(rows: Vec<(&'static str, &'static str)>, counts: Arc<TouchCounts>) -> Self {
        Self {
            rows,
            resolves: true,
            counts,
        }
    }

    fn unresolvable(counts: Arc<TouchCounts>) -> Self {
        Self {
            rows: Vec::new(),
            resolves: false,
            counts,
        }
    }

    fn orient_row(pairs: &[(&str, &str)]) -> OracleRow {
        OracleRow {
            columns: pairs
                .iter()
                .map(|(name, value)| {
                    (
                        (*name).to_owned(),
                        OracleCell::new("VARCHAR2", Some((*value).to_owned())),
                    )
                })
                .collect(),
        }
    }
}

#[async_trait::async_trait(?Send)]
impl OracleConnection for FleetMock {
    fn backend(&self) -> OracleBackend {
        OracleBackend::RustOracle
    }

    async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
        Ok(OracleConnectionInfo {
            backend: Some(OracleBackend::RustOracle),
            current_schema: Some("APP".to_owned()),
            session_user: Some("APP".to_owned()),
            server_version: Some("Oracle Database 23ai".to_owned()),
            ..Default::default()
        })
    }

    async fn query_rows(
        &self,
        _cx: &Cx,
        sql: &str,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, DbError> {
        let normalized = sql.to_ascii_lowercase();
        let orient_object = self
            .rows
            .first()
            .map(|(_, object)| *object)
            .unwrap_or("ORDERS");
        if !self.resolves
            && normalized.contains("from sys.all_objects")
            && normalized.contains("object_id, status, edition_name")
        {
            // This database has never heard of the object: nothing to prove a
            // read against.
            return Ok(Vec::new());
        }
        if let Some(rows) = mock_plain_table_dictionary(sql, binds) {
            return Ok(rows);
        }
        if normalized.contains("from sys.all_tab_modifications") {
            return Ok(vec![Self::orient_row(&[
                ("OWNER", "APP"),
                ("OBJECT_NAME", orient_object),
                ("INSERTS", "3"),
                ("UPDATES", "1"),
                ("DELETES", "0"),
                ("LAST_MODIFIED", "2026-07-13T12:00:00"),
                ("TRUNCATED", "NO"),
                ("DROP_SEGMENTS", "0"),
            ])]);
        }
        if normalized.contains("o.last_ddl_time desc") {
            return Ok(vec![Self::orient_row(&[
                ("OWNER", "APP"),
                ("OBJECT_NAME", orient_object),
                ("OBJECT_TYPE", "TABLE"),
                ("LAST_DDL_TIME", "2026-07-13T12:05:00"),
            ])]);
        }
        if normalized.contains("from sys.all_constraints child") {
            return Ok(vec![Self::orient_row(&[
                ("CHILD_OWNER", "APP"),
                ("CHILD_TABLE", "ORDER_LINES"),
                ("CONSTRAINT_NAME", "ORDER_LINES_ORDER_FK"),
                ("PARENT_OWNER", "APP"),
                ("PARENT_TABLE", "ORDERS"),
                ("CHILD_COLUMN", "ORDER_ID"),
                ("PARENT_COLUMN", "ID"),
                ("COLUMN_POSITION", "1"),
            ])]);
        }
        if normalized.contains("from sys.all_objects") {
            return Ok(vec![Self::orient_row(&[
                ("OWNER", "APP"),
                ("OBJECT_NAME", orient_object),
                ("OBJECT_TYPE", "TABLE"),
            ])]);
        }
        self.counts.query.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .rows
            .iter()
            .map(|(id, val)| OracleRow {
                columns: vec![
                    (
                        "ID".to_owned(),
                        OracleCell::new("NUMBER", Some((*id).to_owned())),
                    ),
                    (
                        "VAL".to_owned(),
                        OracleCell::new("VARCHAR2", Some((*val).to_owned())),
                    ),
                ],
            })
            .collect())
    }

    async fn execute(&self, _cx: &Cx, _s: &str, _b: &[OracleBind]) -> Result<u64, DbError> {
        Ok(0)
    }

    async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }

    async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
        Ok(())
    }
}

const FLEET_CONFIG: &str = r#"
    default_profile = "prod"

    [[profiles]]
    name = "prod"
    connect_string = "prod:1521/svc"

    [[profiles]]
    name = "staging"
    connect_string = "staging:1521/svc"
"#;

/// A fleet whose staging profile masks VAL, so the two databases no longer agree
/// on what a VAL value even is.
const FLEET_CONFIG_STAGING_MASKS_VAL: &str = r#"
    default_profile = "prod"

    [[profiles]]
    name = "prod"
    connect_string = "prod:1521/svc"

    [[profiles]]
    name = "staging"
    connect_string = "staging:1521/svc"

    [profiles.masking]
    mask_unknown_default = true

    [[profiles.masking.rules]]
    column_match = { column = "VAL" }
    action = "mask"
"#;

/// H3: the staging source masks object names (and fail-closes any unlisted
/// metadata). The merged catalog must preserve that exact source policy rather
/// than serializing staging's identifiers under the active prod profile.
const FLEET_CATALOG_CONFIG_STAGING_MASKS_OBJECT_NAME: &str = r#"
    default_profile = "prod"

    [[profiles]]
    name = "prod"
    connect_string = "prod:1521/svc"

    [[profiles]]
    name = "staging"
    connect_string = "staging:1521/svc"

    [profiles.masking]
    mask_unknown_default = true

    [[profiles.masking.rules]]
    column_match = { column = "OBJECT_NAME" }
    action = "mask"
"#;

/// This config deliberately differs from [`FLEET_CONFIG`] only by a private
/// profile containing a synthetic secret object. H3 tests compare its output
/// with the one-profile configuration below: a hidden database changes neither
/// names, counts, nor any roster-shaped response field.
const FLEET_CATALOG_CONFIG_WITH_HIDDEN_PROFILE: &str = r#"
    default_profile = "prod"

    [[profiles]]
    name = "prod"
    connect_string = "prod:1521/svc"

    [[profiles]]
    name = "private"
    connect_string = "private:1521/svc"
"#;

const FLEET_CATALOG_CONFIG_WITHOUT_HIDDEN_PROFILE: &str = r#"
    default_profile = "prod"

    [[profiles]]
    name = "prod"
    connect_string = "prod:1521/svc"
"#;

/// What each profile's connector call should produce.
#[derive(Clone)]
enum FleetLane {
    Rows(Vec<(&'static str, &'static str)>),
    Unresolvable,
    Unreachable,
}

/// Build a dispatcher over a synthetic fleet: `connect` is consulted per profile
/// name, exactly as `oracle_switch_profile`'s connector would be.
fn fleet_dispatcher(
    config_toml: &str,
    exposure: McpExposurePolicy,
    lanes: Vec<(&'static str, FleetLane)>,
    connector_calls: Arc<Mutex<Vec<String>>>,
) -> OracleDispatcher {
    let config = OracleMcpConfig::from_toml_str(config_toml).expect("fleet config");
    let drain = ProfileDrainState::from_config(config);
    let counts = Arc::new(TouchCounts::default());
    let dispatcher = OracleDispatcher::new_switchable_with_custom_tools_and_stateless(
        Box::new(OneRowMock),
        Some("prod".to_owned()),
        default_read_only_level(),
        Arc::new(move |_cx, generation| {
            let profile = generation.profile().to_owned();
            connector_calls
                .lock()
                .expect("connector calls")
                .push(profile.clone());
            // Resolve the lane to an owned value before the future: the returned
            // future may not borrow the connector's captured state.
            let lane = lanes
                .iter()
                .find(|(name, _)| *name == profile)
                .map(|(_, lane)| lane.clone());
            let counts = Arc::clone(&counts);
            Box::pin(async move {
                match lane {
                    Some(FleetLane::Rows(rows)) => Ok(session_bundle(FleetMock::new(rows, counts))),
                    Some(FleetLane::Unresolvable) => {
                        Ok(session_bundle(FleetMock::unresolvable(counts)))
                    }
                    Some(FleetLane::Unreachable) => {
                        Err(DbError::Connect("ORA-12541: TNS:no listener".to_owned()))
                    }
                    None => Err(DbError::Connect(format!(
                        "no synthetic lane for profile `{profile}`"
                    ))),
                }
            })
        }),
        StatelessReadStrategy::none(),
        CustomToolCatalog::default(),
        None,
    )
    .with_profile_drain_state(drain);
    // Masked results are refused without a hash-chain binding (Arc M), so a fleet
    // whose profiles mask anything needs a real audit sink.
    use oraclemcp_audit::{AuditError, AuditRecord, AuditSink, MemoryAuditSink, SigningKey};
    struct FleetSink(MemoryAuditSink);
    impl AuditSink for FleetSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
        }
        fn flush(&self) -> Result<(), AuditError> {
            self.0.flush()
        }
    }
    let auditor = Arc::new(oraclemcp_audit::Auditor::new(
        Box::new(FleetSink(MemoryAuditSink::new())),
        SigningKey::new("test-key", b"cross-db-diff-test-key-1234567890".to_vec())
            .expect("valid test key"),
    ));
    dispatcher.with_mcp_exposure(exposure).with_auditor(auditor)
}

fn cross_db_args() -> Value {
    json!({
        "sql": "SELECT id, val FROM app.orders ORDER BY id",
        "profile_a": "prod",
        "profile_b": "staging",
        "key": ["ID"],
    })
}

#[test]
fn fleet_orient_returns_every_visible_profile_when_one_lane_is_unreachable() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatcher = fleet_dispatcher(
        FLEET_CONFIG,
        McpExposurePolicy::AllowAll,
        vec![
            ("prod", FleetLane::Rows(vec![("1", "ORDERS")])),
            ("staging", FleetLane::Unreachable),
        ],
        Arc::clone(&calls),
    );

    let out = dispatcher
        .dispatch(
            "oracle_orient",
            json!({
                "fleet": true,
                "owner": "app",
                "include": ["schema", "freshness"],
            }),
        )
        .expect("a single unreachable lane must not fail fleet orientation");

    let invalid = dispatcher
        .dispatch("oracle_orient", json!({ "fleet": "yes" }))
        .expect_err("fleet must be a JSON boolean");
    assert_eq!(invalid.error_class, ErrorClass::InvalidArguments);

    assert_eq!(out["summary"]["profile_count"], json!(2));
    assert_eq!(out["summary"]["reachable_count"], json!(1));
    assert_eq!(out["summary"]["unreachable_count"], json!(1));
    let profiles = out["profiles"]
        .as_array()
        .expect("per-profile result array");
    assert_eq!(profiles.len(), 2, "the unavailable profile is not omitted");

    let prod = &profiles[0];
    assert_eq!(prod["profile"], json!("prod"));
    assert_eq!(prod["status"], json!("REACHABLE"));
    assert_eq!(
        prod["connection"]["server_version"],
        json!("Oracle Database 23ai")
    );
    assert_eq!(prod["orient"]["owner"], json!("APP"));
    assert_eq!(prod["orient"]["schema"][0]["object_name"], json!("ORDERS"));
    assert!(prod["orient"].get("fks").is_none());
    assert!(prod["orient"].get("recent_ddl").is_none());
    assert_eq!(prod["drift"]["baseline_profile"], json!("prod"));
    assert_eq!(prod["drift"]["schema_changed"], json!(false));

    let staging = &profiles[1];
    assert_eq!(staging["profile"], json!("staging"));
    assert_eq!(staging["status"], json!("UNREACHABLE"));
    assert_eq!(staging["error"]["code"], json!("UNREACHABLE"));
    assert!(staging.get("orient").is_none());
    assert!(
        !out.to_string().contains("ORA-12541"),
        "fleet output must not expose raw connection diagnostics"
    );
    assert_eq!(
        &*calls.lock().expect("connector calls"),
        &["prod".to_owned(), "staging".to_owned()],
        "every visible configured profile is attempted independently"
    );
}

#[test]
fn fleet_orient_compares_each_reachable_profile_to_a_stable_baseline() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatcher = fleet_dispatcher(
        FLEET_CONFIG,
        McpExposurePolicy::AllowAll,
        vec![
            ("prod", FleetLane::Rows(vec![("1", "ORDERS")])),
            ("staging", FleetLane::Rows(vec![("1", "INVOICES")])),
        ],
        calls,
    );

    let out = dispatcher
        .dispatch("oracle_orient", json!({ "fleet": true, "owner": "APP" }))
        .expect("two reachable lanes orient successfully");
    let profiles = out["profiles"].as_array().expect("fleet profile array");
    assert_eq!(profiles[0]["drift"]["baseline_profile"], json!("prod"));
    assert_eq!(profiles[0]["drift"]["schema_changed"], json!(false));
    assert_eq!(profiles[1]["drift"]["baseline_profile"], json!("prod"));
    assert_eq!(profiles[1]["drift"]["schema_changed"], json!(true));
    assert_eq!(profiles[1]["drift"]["recent_ddl_changed"], json!(true));
    assert_eq!(profiles[1]["drift"]["server_version_changed"], json!(false));
}

#[test]
fn fleet_catalog_masks_each_profile_before_merging_results() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatcher = fleet_dispatcher(
        FLEET_CATALOG_CONFIG_STAGING_MASKS_OBJECT_NAME,
        McpExposurePolicy::AllowAll,
        vec![
            ("prod", FleetLane::Rows(vec![("1", "PUBLIC_ORDERS")])),
            ("staging", FleetLane::Rows(vec![("1", "PAYROLL_EXPORT")])),
        ],
        Arc::clone(&calls),
    );

    let out = dispatcher
        .dispatch(
            "oracle_search_objects",
            json!({ "fleet": true, "detail_level": "names", "owner": "APP" }),
        )
        .expect("the egress-filtered fleet catalog succeeds");

    assert_eq!(out["fleet"], json!(true));
    assert_eq!(out["detail_level"], json!("names"));
    assert_eq!(out["count"], json!(2));
    let staging = out["results"]
        .as_array()
        .expect("catalog rows")
        .iter()
        .find(|row| row["profile"] == "staging")
        .expect("staging row");
    assert_eq!(staging["object_name"], json!("<masked>"));
    let certificates = out["mask_certificates"].as_array().expect("certificates");
    let staging_certificate = certificates
        .iter()
        .find(|entry| entry["profile"] == "staging")
        .expect("staging masking certificate");
    assert_eq!(
        staging_certificate["certificate"]["decisions"][1]["column"],
        json!("OBJECT_NAME")
    );
    assert_eq!(
        staging_certificate["certificate"]["decisions"][1]["action"],
        json!("mask")
    );
    assert!(
        staging_certificate["certificate"]["audit_entry_hash"].is_string(),
        "a transformed fleet row must be audit-bound before it leaves dispatch"
    );
    assert!(
        !out.to_string().contains("PAYROLL_EXPORT"),
        "the source object name must never reach the merged response"
    );
    assert!(out.get("profiles").is_none() && out.get("summary").is_none());
    assert_eq!(
        &*calls.lock().expect("connector calls"),
        &["prod".to_owned(), "staging".to_owned()],
        "the two MCP-visible profiles are independently searched"
    );

    let err = dispatcher
        .dispatch("oracle_search_objects", json!({ "fleet": true }))
        .expect_err("fleet catalog cannot expose an unmasked enriched shape");
    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert!(err.message.contains("detail_level=names"));
}

#[test]
fn fleet_catalog_hidden_profile_is_indistinguishable_from_absence() {
    let hidden_calls = Arc::new(Mutex::new(Vec::new()));
    let with_hidden = fleet_dispatcher(
        FLEET_CATALOG_CONFIG_WITH_HIDDEN_PROFILE,
        McpExposurePolicy::AllowList(["prod".to_owned()].into_iter().collect()),
        vec![
            ("prod", FleetLane::Rows(vec![("1", "PUBLIC_ORDERS")])),
            ("private", FleetLane::Rows(vec![("1", "SECRET_PAYROLL")])),
        ],
        Arc::clone(&hidden_calls),
    );
    let without_hidden = fleet_dispatcher(
        FLEET_CATALOG_CONFIG_WITHOUT_HIDDEN_PROFILE,
        McpExposurePolicy::AllowAll,
        vec![("prod", FleetLane::Rows(vec![("1", "PUBLIC_ORDERS")]))],
        Arc::new(Mutex::new(Vec::new())),
    );
    let args = json!({ "fleet": true, "detail_level": "names", "owner": "APP" });

    let hidden_out = with_hidden
        .dispatch("oracle_search_objects", args.clone())
        .expect("hidden profile cannot make the catalog fail");
    let absent_out = without_hidden
        .dispatch("oracle_search_objects", args)
        .expect("one-profile catalog succeeds");

    assert_eq!(
        hidden_out, absent_out,
        "adding a profile the caller cannot read must not change names, object counts, \
         or any absence-detectable response field"
    );
    let rendered = hidden_out.to_string();
    assert!(!rendered.contains("private"));
    assert!(!rendered.contains("SECRET_PAYROLL"));
    assert!(hidden_out.get("profiles").is_none() && hidden_out.get("summary").is_none());
    assert_eq!(
        &*hidden_calls.lock().expect("connector calls"),
        &["prod".to_owned()],
        "a hidden profile must be rejected before its connector or credentials are touched"
    );
}

#[test]
fn cross_db_diff_returns_the_exact_delta_and_omits_rows_identical_in_both() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatcher = fleet_dispatcher(
        FLEET_CONFIG,
        McpExposurePolicy::AllowAll,
        vec![
            (
                "prod",
                // ID=1 is identical in both. ID=2 exists only in prod. ID=3 has
                // drifted. ID=4 exists only in staging.
                FleetLane::Rows(vec![("1", "same"), ("2", "prod-only"), ("3", "prod-value")]),
            ),
            (
                "staging",
                FleetLane::Rows(vec![
                    ("1", "same"),
                    ("3", "staging-value"),
                    ("4", "staging-only"),
                ]),
            ),
        ],
        Arc::clone(&calls),
    );

    let out = dispatcher
        .dispatch("oracle_diff", cross_db_args())
        .expect("cross-database diff succeeds");

    assert_eq!(out["keyed"], json!(true));
    assert_eq!(out["key_columns"], json!(["ID"]));
    assert_eq!(
        out["removed"],
        json!([{ "ID": "2", "VAL": "prod-only" }]),
        "a row only prod has must be reported as removed"
    );
    assert_eq!(
        out["added"],
        json!([{ "ID": "4", "VAL": "staging-only" }]),
        "a row only staging has must be reported as added"
    );
    assert_eq!(out["changed"].as_array().expect("changed").len(), 1);
    assert_eq!(out["changed"][0]["key"], json!({ "ID": "3" }));
    assert_eq!(
        out["changed"][0]["before"],
        json!({ "ID": "3", "VAL": "prod-value" })
    );
    assert_eq!(
        out["changed"][0]["after"],
        json!({ "ID": "3", "VAL": "staging-value" })
    );

    // The row that is identical in both databases is the whole point: it must not
    // appear anywhere in the delta.
    let delta = format!("{}{}{}", out["added"], out["removed"], out["changed"]);
    assert!(
        !delta.contains("same"),
        "a row identical in both databases must be absent from the delta, got {delta}"
    );

    // Provenance: a cross-database delta is uninterpretable without knowing which
    // database each side was.
    assert_eq!(out["source_a"]["profile"], json!("prod"));
    assert_eq!(out["source_b"]["profile"], json!("staging"));

    assert_eq!(
        &*calls.lock().expect("calls"),
        &["prod".to_owned(), "staging".to_owned()],
        "each side is read on its own connection, opened through the profile connector"
    );
}

#[test]
fn cross_db_diff_refuses_an_unreachable_side_instead_of_claiming_no_differences() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatcher = fleet_dispatcher(
        FLEET_CONFIG,
        McpExposurePolicy::AllowAll,
        vec![
            ("prod", FleetLane::Rows(vec![("1", "same")])),
            ("staging", FleetLane::Unreachable),
        ],
        Arc::clone(&calls),
    );

    let err = dispatcher
        .dispatch("oracle_diff", cross_db_args())
        .expect_err("an unreachable database cannot produce a delta");

    // The dangerous failure mode for a prod-vs-staging tool is a successful,
    // empty delta: "they agree!". It must fail, and say which side failed.
    assert!(
        err.message.contains("side b") && err.message.contains("staging"),
        "the refusal must name the side and profile that failed: {}",
        err.message
    );
    assert!(
        err.message.contains("no delta can be reported"),
        "the refusal must be explicit that no comparison happened: {}",
        err.message
    );
}

#[test]
fn cross_db_diff_cannot_reach_a_profile_the_server_does_not_expose() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatcher = fleet_dispatcher(
        FLEET_CONFIG,
        // E5: staging is not exposed on the MCP surface at all.
        McpExposurePolicy::AllowList(["prod".to_owned()].into_iter().collect()),
        vec![
            ("prod", FleetLane::Rows(vec![("1", "same")])),
            ("staging", FleetLane::Rows(vec![("1", "leaked")])),
        ],
        Arc::clone(&calls),
    );

    let err = dispatcher
        .dispatch("oracle_diff", cross_db_args())
        .expect_err("a hidden profile must not be reachable through a diff");

    assert_eq!(err.error_class, ErrorClass::InvalidArguments);
    assert!(
        err.message.contains("not available"),
        "a hidden profile is refused with the same uniform envelope as a switch: {}",
        err.message
    );
    assert!(
        !calls.lock().expect("calls").contains(&"staging".to_owned()),
        "the connector must never run for a non-exposed profile — credentials are \
         not resolved for a database the caller may not reach"
    );
}

#[test]
fn cross_db_diff_classifies_the_statement_against_each_database_separately() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatcher = fleet_dispatcher(
        FLEET_CONFIG,
        McpExposurePolicy::AllowAll,
        vec![
            ("prod", FleetLane::Rows(vec![("1", "same")])),
            // The same SQL text names nothing provable in staging's catalog.
            ("staging", FleetLane::Unresolvable),
        ],
        Arc::clone(&calls),
    );

    let err = dispatcher
        .dispatch("oracle_diff", cross_db_args())
        .expect_err("a statement proven read-only in prod is not thereby proven in staging");

    assert!(
        err.message.contains("side b") && err.message.contains("staging"),
        "the refusal must name the database whose catalog could not prove the read: {}",
        err.message
    );
}

#[test]
fn cross_db_diff_refuses_masked_columns_it_cannot_compare() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatcher = fleet_dispatcher(
        FLEET_CONFIG_STAGING_MASKS_VAL,
        McpExposurePolicy::AllowAll,
        vec![
            ("prod", FleetLane::Rows(vec![("1", "plaintext")])),
            ("staging", FleetLane::Rows(vec![("1", "plaintext")])),
        ],
        Arc::clone(&calls),
    );

    let err = dispatcher
        .dispatch("oracle_diff", cross_db_args())
        .expect_err("a column masked on one side only cannot be compared");

    assert_eq!(err.error_class, ErrorClass::PolicyDenied);
    assert!(
        err.message.contains("VAL"),
        "the refusal must name the offending column: {}",
        err.message
    );
    assert!(
        err.message.contains("drifted"),
        "masking policy drift between the two databases is the reason: {}",
        err.message
    );
    // The rows are in fact identical, so a naive mask-then-compare would have
    // reported `changed` (plaintext vs `<masked>`) — a delta that is simply
    // false. Refusing is the only honest answer.
}

#[test]
fn diff_needs_either_two_scns_or_two_profiles() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let dispatcher = fleet_dispatcher(
        FLEET_CONFIG,
        McpExposurePolicy::AllowAll,
        vec![("prod", FleetLane::Rows(vec![("1", "same")]))],
        Arc::clone(&calls),
    );

    let err = dispatcher
        .dispatch(
            "oracle_diff",
            json!({ "sql": "SELECT id, val FROM app.orders" }),
        )
        .expect_err("a diff with neither two SCNs nor two profiles has no two sides");
    assert!(
        err.message.contains("scn_a and scn_b") && err.message.contains("profile_a and profile_b"),
        "the refusal must state both ways to name two sides: {}",
        err.message
    );

    let half = dispatcher
        .dispatch(
            "oracle_diff",
            json!({ "sql": "SELECT id, val FROM app.orders", "profile_a": "prod" }),
        )
        .expect_err("naming one profile is an incomplete cross-database diff");
    assert!(
        half.message.contains("both profile_a and profile_b"),
        "a half-specified fleet diff must not silently fall back to the active database: {}",
        half.message
    );

    let same = dispatcher
        .dispatch(
            "oracle_diff",
            json!({
                "sql": "SELECT id, val FROM app.orders",
                "profile_a": "prod",
                "profile_b": "prod",
            }),
        )
        .expect_err("comparing a database with itself at one point in time is always empty");
    assert!(
        same.message.contains("against itself"),
        "an always-empty delta must be refused, not returned: {}",
        same.message
    );
}

#[test]
fn oracle_diff_scn_accepts_lossless_query_number_strings_and_refuses_non_u64_values() {
    let parsed: DiffArgs = parse_args(
        "oracle_diff",
        json!({
            "sql": "SELECT id FROM app.orders",
            "scn_a": "18446744073709551615",
            "scn_b": 42,
        }),
    )
    .expect("lossless NUMBER strings from oracle_query are valid SCN inputs");
    assert_eq!(parsed.scn_a, Some(u64::MAX));
    assert_eq!(parsed.scn_b, Some(42));

    for invalid in [
        json!(""),
        json!(" 42"),
        json!("+42"),
        json!("-42"),
        json!("42.0"),
        json!("18446744073709551616"),
        json!(-1),
        json!(42.0),
        json!(true),
    ] {
        let Err(err) = parse_args::<DiffArgs>(
            "oracle_diff",
            json!({ "sql": "SELECT id FROM app.orders", "scn_a": invalid }),
        ) else {
            panic!("only unsigned 64-bit decimal SCNs are accepted");
        };
        assert_eq!(err.error_class, ErrorClass::InvalidArguments);
        assert!(err.message.contains("unsigned 64-bit decimal integer"));
    }
}

// --- Arc I / bead .11.2 — the dry run (oracle_preview_dml) ------------------

/// The dry run really executes, inside a savepoint the server owns, and really
/// takes it back: the transaction ends where it started and nothing is committed.
#[test]
fn preview_dml_runs_the_statement_in_a_sandbox_and_rolls_it_back() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);

    let preview = dispatcher
        .dispatch(
            "oracle_preview_dml",
            json!({
                "sql": "UPDATE app.employees SET salary = salary * 2 WHERE id = :1",
                "binds": [100],
                "witness": "SELECT e.id FROM app.employees e WHERE e.id = :1",
                "witness_binds": [100],
            }),
        )
        .expect("a reversible DML can be dry-run");
    assert_eq!(preview["previewed"], json!(true));
    assert_eq!(preview["reversible"], json!(true));
    assert_eq!(preview["rolled_back"], json!(true));
    assert_eq!(preview["committed"], json!(false));
    assert_eq!(preview["rows_affected"], json!(3));
    assert_eq!(
        preview["sandbox"],
        json!({"status":"computed", "value":3}),
        "successful sandbox must expose the typed computed row count",
    );
    assert_eq!(preview["cannot_undo"], json!([]));
    assert!(
        preview["before"].is_object() && preview["after"].is_object(),
        "the witness read shows the rows before and after: {preview}"
    );

    let executed = executed_statements(&state);
    assert_eq!(
        executed.first().map(String::as_str),
        Some("SAVEPOINT OMCP_PREVIEW_DML"),
        "the dry run opens its own sandbox first: {executed:?}"
    );
    assert_eq!(
        executed.last().map(String::as_str),
        Some("ROLLBACK TO SAVEPOINT OMCP_PREVIEW_DML"),
        "and takes it back last: {executed:?}"
    );
    assert!(
        executed
            .iter()
            .any(|sql| sql.contains("UPDATE app.employees")),
        "the DML really ran: {executed:?}"
    );
    assert_eq!(
        state.commits.load(Ordering::SeqCst),
        0,
        "a dry run commits nothing"
    );
    assert_eq!(
        state.rollbacks.load(Ordering::SeqCst),
        1,
        "with no workspace open it also ends the transaction, like any rollback preview"
    );
}

/// A dry run must not cause an effect it cannot take back. A sequence NEXTVAL
/// advances independently of rollback, so the statement is refused and labeled —
/// never executed "just to see".
#[test]
fn preview_dml_labels_what_it_cannot_undo_instead_of_running_it() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);

    let preview = dispatcher
        .dispatch(
            "oracle_preview_dml",
            json!({ "sql": "INSERT INTO orders (id) VALUES (app_seq.NEXTVAL)" }),
        )
        .expect("the tool answers rather than erroring — it has something honest to say");
    assert_eq!(preview["previewed"], json!(false));
    assert_eq!(preview["reversible"], json!(false));
    assert_eq!(preview["committed"], json!(false));
    let cannot_undo = preview["cannot_undo"]
        .as_array()
        .expect("cannot_undo is a list");
    assert_eq!(cannot_undo.len(), 1);
    assert!(
        cannot_undo[0]
            .as_str()
            .is_some_and(|reason| reason.contains("rollback")),
        "the label must say WHY it cannot be undone: {cannot_undo:?}"
    );
    assert!(
        executed_statements(&state).is_empty(),
        "nothing ran: the sequence was never advanced by a 'dry' run"
    );
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

/// The sandbox nests inside an open reversible workspace: it rolls back to its
/// own savepoint, so the agent's checkpoints and held work survive intact.
#[test]
fn preview_dml_nests_inside_an_open_workspace_without_disturbing_it() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    dispatcher
        .dispatch("oracle_checkpoint", json!({ "name": "cp" }))
        .expect("checkpoint");
    let confirm = preview_hold_confirm(&dispatcher, "UPDATE t SET c = 1", json!([]));
    dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "UPDATE t SET c = 1", "hold": true, "confirm": confirm }),
        )
        .expect("held DML");

    let preview = dispatcher
        .dispatch(
            "oracle_preview_dml",
            json!({ "sql": "DELETE FROM t WHERE c = 1" }),
        )
        .expect("a dry run inside the workspace");
    assert_eq!(preview["previewed"], json!(true));
    assert_eq!(
        state.rollbacks.load(Ordering::SeqCst),
        0,
        "the sandbox must NOT end the transaction — that would discard the held work"
    );

    let undo = dispatcher
        .dispatch("oracle_undo_to", json!({ "name": "cp" }))
        .expect("the workspace survived the dry run");
    assert_eq!(
        undo["discarded_statements"],
        json!(1),
        "the held statement is still there, and still the agent's to undo"
    );
}

/// DDL cannot be dry-run (Oracle commits it implicitly), a read needs no sandbox,
/// and the preview mints no authority to commit.
#[test]
fn preview_dml_refuses_what_it_cannot_sandbox_and_grants_nothing() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        ddl_level(),
    );

    let ddl = dispatcher
        .dispatch(
            "oracle_preview_dml",
            json!({ "sql": "CREATE TABLE t (id NUMBER)" }),
        )
        .expect_err("DDL commits implicitly, so no sandbox could take it back");
    assert_eq!(ddl.error_class, ErrorClass::InvalidArguments);

    let read = dispatcher
        .dispatch("oracle_preview_dml", json!({ "sql": "SELECT 1 FROM dual" }))
        .expect_err("a read needs no sandbox");
    assert_eq!(read.error_class, ErrorClass::ForbiddenStatement);
    assert_eq!(read.suggested_tool.as_deref(), Some("oracle_query"));
    assert!(
        state.executed.lock().expect("executed mutex").is_empty()
            && state.queried.lock().expect("queried mutex").is_empty(),
        "an unproven read must be redirected before the write-preview sandbox reaches Oracle"
    );

    let sql = "UPDATE employees SET salary = 1 WHERE employee_id = 100";
    let preview = dispatcher
        .dispatch("oracle_preview_dml", json!({ "sql": sql }))
        .expect("the dry run itself is allowed");
    assert!(
        preview.get("execute_confirmation").is_none() && preview.get("confirm").is_none(),
        "the preview must mint NO confirmation: committing re-classifies through oracle_execute"
    );
    // And the commit path still demands its own grant.
    let unconfirmed = dispatcher
        .dispatch("oracle_execute", json!({ "sql": sql, "commit": true }))
        .expect_err("a dry run authorizes nothing");
    assert_eq!(unconfirmed.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

/// The witness is an ordinary read, held to the same fail-closed classifier: it
/// is not a side door for unproven SQL.
#[test]
fn the_witness_read_is_classifier_proven() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);

    let error = dispatcher
        .dispatch(
            "oracle_preview_dml",
            json!({
                "sql": "UPDATE t SET c = 1",
                "witness": "DELETE FROM audit_log",
            }),
        )
        .expect_err("a write dressed as a witness must be refused");
    assert!(
        matches!(
            error.error_class,
            ErrorClass::ForbiddenStatement | ErrorClass::OperatingLevelTooLow
        ),
        "unexpected class {:?}",
        error.error_class
    );
    assert!(
        executed_statements(&state).is_empty(),
        "the refusal happens before the sandbox is even opened"
    );
}

// --- Arc I / bead .11.3 — commit re-classifies; cannot-undo is labeled --------

/// SEC-1: the commit path never trusts the previewed verdict. It re-classifies
/// the exact statement it is about to run and gates on THAT verdict, and the
/// grant is digest-bound to the previewed text — so a statement that changed
/// since the preview cannot ride the old confirmation in.
#[test]
fn commit_re_classifies_and_refuses_a_statement_that_changed_since_preview() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);

    let previewed = "UPDATE employees SET salary = 1 WHERE employee_id = 100";
    let confirm = preview_confirm(&dispatcher, previewed);

    // Same confirmation, a different statement: refused. The grant is bound to
    // the digest of what was reviewed, not to "the last preview".
    let tampered = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": "DELETE FROM employees WHERE employee_id = 100",
                "commit": true,
                "confirm": confirm.clone(),
            }),
        )
        .expect_err("a confirmation cannot be moved onto another statement");
    assert_eq!(tampered.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(
        state.commits.load(Ordering::SeqCst),
        0,
        "the swapped statement never reached a commit"
    );
    assert!(
        executed_statements(&state).is_empty(),
        "and never reached the database at all"
    );

    // Even a whitespace-different rendering of the same intent is a different
    // statement: the digest is over the exact text that was reviewed.
    let respaced = dispatcher
        .dispatch(
            "oracle_execute",
            json!({
                "sql": "UPDATE employees SET salary = 1 WHERE employee_id  =  100",
                "commit": true,
                "confirm": confirm.clone(),
            }),
        )
        .expect_err("the grant is digest-bound to the exact previewed text");
    assert_eq!(respaced.error_class, ErrorClass::RepreviewRequired);

    // The exact previewed statement still commits — the refusals above consumed
    // nothing, because a mismatched digest is not a spent grant.
    let ok = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": previewed, "commit": true, "confirm": confirm }),
        )
        .expect("the exact reviewed statement commits");
    assert_eq!(ok["committed"], json!(true));
    assert_eq!(state.commits.load(Ordering::SeqCst), 1);
}

/// The confirmation is single-use: a replay of the same token, for the same
/// statement, is refused — a commit cannot be repeated by resending the call.
#[test]
fn the_commit_grant_is_consumed_exactly_once() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    let sql = "UPDATE employees SET salary = 1 WHERE employee_id = 100";
    let confirm = preview_confirm(&dispatcher, sql);

    let first = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirm": confirm.clone() }),
        )
        .expect("first commit");
    assert_eq!(first["committed"], json!(true));

    let replay = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirm": confirm }),
        )
        .expect_err("a spent confirmation cannot commit again");
    assert_eq!(replay.error_class, ErrorClass::ChallengeRequired);
    assert_eq!(
        state.commits.load(Ordering::SeqCst),
        1,
        "exactly one commit reached Oracle"
    );
}

/// SEC-1, the other direction: a session that has dropped back below the level
/// the statement needs is refused at apply time, even holding a confirmation
/// that was valid when it was minted. The gate is re-evaluated, never replayed.
#[test]
fn commit_re_evaluates_the_level_gate_and_never_replays_the_previewed_one() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    let sql = "UPDATE employees SET salary = 1 WHERE employee_id = 100";
    let confirm = preview_confirm(&dispatcher, sql);

    dispatcher
        .dispatch("disable_writes", json!({}))
        .expect("drop back to READ_ONLY");

    let refused = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": true, "confirm": confirm }),
        )
        .expect_err("the level is re-checked at apply, not taken from the preview");
    assert_eq!(refused.error_class, ErrorClass::OperatingLevelTooLow);
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert!(
        executed_statements(&state)
            .iter()
            .all(|sql| !sql.contains("UPDATE employees")),
        "the refused statement never ran"
    );
}

/// A rolled-back statement whose effect ESCAPES the rollback must not be able to
/// read as "nothing happened". `rolled_back` describes the transaction; when a
/// sequence advanced anyway, the response says so in the same words the dry run
/// uses.
#[test]
fn a_rolled_back_statement_that_escapes_rollback_is_labeled_cannot_undo() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    let sql = "INSERT INTO orders (id) VALUES (app_seq.NEXTVAL)";
    let confirm = preview_confirm_with_args(&dispatcher, json!({ "sql": sql, "commit": false }));

    let out = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": sql, "commit": false, "confirm": confirm }),
        )
        .expect("a NEXTVAL statement runs with its grant even at commit=false");
    assert_eq!(out["rolled_back"], json!(true), "the transaction went back");
    assert_eq!(
        out["fully_reverted"],
        json!(false),
        "but the statement did not: the sequence advanced anyway"
    );
    let cannot_undo = out["cannot_undo"].as_array().expect("cannot_undo list");
    assert_eq!(cannot_undo.len(), 1);
    assert!(
        cannot_undo[0]
            .as_str()
            .is_some_and(|reason| reason.contains("rollback")),
        "the label must say why: {cannot_undo:?}"
    );

    // A plainly reversible statement carries no such label — the honesty is
    // targeted, not blanket noise.
    let plain = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "UPDATE employees SET salary = 1 WHERE employee_id = 100" }),
        )
        .expect("an ordinary rollback preview");
    assert_eq!(plain["rolled_back"], json!(true));
    assert!(plain.get("cannot_undo").is_none());
    assert!(plain.get("fully_reverted").is_none());
}

// ===========================================================================
// Arc N — a configured policy actually GOVERNS dispatch (bead oraclemcp-uhyc).
//
// The evaluator existed and nothing called it: a profile could carry a deny rule
// and the server would neither honour it nor say that it had not. These tests
// pin the four properties that make it real, and they are the reason the guard's
// tighten-only contract is worth anything on the dispatch path.
// ===========================================================================

use oraclemcp_guard::{
    SqlPolicyConfig, SqlPolicyEffectConfig, SqlPolicyMatchConfig, SqlPolicyRuleConfig,
    SqlPolicyVerb,
};

fn policy_rule(
    id: &str,
    verb: SqlPolicyVerb,
    effect: SqlPolicyEffectConfig,
) -> SqlPolicyRuleConfig {
    SqlPolicyRuleConfig {
        id: id.to_owned(),
        match_clause: SqlPolicyMatchConfig {
            schema: Some("APP".to_owned()),
            object: Some("EMPLOYEES".to_owned()),
            verb: Some(verb),
            principal: None,
        },
        effect,
    }
}

fn sql_policy(rules: Vec<SqlPolicyRuleConfig>) -> SqlPolicyConfig {
    SqlPolicyConfig { version: 1, rules }
}

/// The mocks describe `current_schema = "APP"`, which is where the policy's
/// server-derived schema comes from — never from a tool argument.
fn policed_dispatcher(state: &Arc<ExecState>, policy: SqlPolicyConfig) -> OracleDispatcher {
    OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(state))),
        Some("dev".to_owned()),
        read_write_level(),
    )
    .with_sql_policy(Some(policy))
}

/// A configured Deny actually refuses at dispatch — before the level gate, before
/// a grant is consumed, before the database is touched — and the response carries
/// the proof in the shape the operator console already parses.
#[test]
fn a_configured_deny_rule_refuses_the_statement_at_dispatch() {
    let state = Arc::new(ExecState::default());
    let dispatcher = policed_dispatcher(
        &state,
        sql_policy(vec![policy_rule(
            "no-prod-deletes",
            SqlPolicyVerb::Delete,
            SqlPolicyEffectConfig::Deny,
        )]),
    );

    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "DELETE FROM app.employees WHERE id = 1", "commit": false }),
        )
        .expect_err("a configured deny rule must refuse");
    assert_eq!(error.error_class, ErrorClass::PolicyDenied);
    let tightening = error
        .structured_reason
        .as_ref()
        .and_then(|reason| reason.policy_tightening.clone())
        .expect("the refusal carries the ADR-0009 proof");
    assert_eq!(tightening["Deny"]["reason"], json!("matching_deny_rule"));
    assert_eq!(
        tightening["Deny"]["matched_rule_ids"],
        json!(["no-prod-deletes"])
    );
    assert!(
        state.executed.lock().expect("exec mutex").is_empty(),
        "a denied statement never reaches the database"
    );
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

/// A Narrow raises the required level, and the raised level is the one the gate
/// enforces: a session that satisfies the CLASSIFIER's level but not the policy's
/// floor is refused.
#[test]
fn a_narrow_raises_the_required_level_and_the_raised_level_is_gated() {
    let state = Arc::new(ExecState::default());
    // The classifier calls this UPDATE READ_WRITE; the policy floors it at DDL.
    let policy = sql_policy(vec![policy_rule(
        "employees-need-ddl",
        SqlPolicyVerb::Update,
        SqlPolicyEffectConfig::RequireLevel {
            level: OperatingLevel::Ddl,
        },
    )]);
    let sql = "UPDATE app.employees SET name = name WHERE id = 1";

    // A READ_WRITE session clears the classifier but NOT the policy floor.
    let read_write = policed_dispatcher(&state, policy.clone());
    let refused = read_write
        .dispatch("oracle_execute", json!({ "sql": sql }))
        .expect_err("the policy floor is above this session's level");
    assert_eq!(refused.error_class, ErrorClass::OperatingLevelTooLow);
    assert!(
        state.executed.lock().expect("exec mutex").is_empty(),
        "the floor is enforced before the database is touched"
    );

    // A DDL session satisfies the floor, and the response reports what the policy
    // took away: the level it narrowed FROM and the level it narrowed TO.
    let ddl = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        ddl_level(),
    )
    .with_sql_policy(Some(policy));
    let out = ddl
        .dispatch("oracle_execute", json!({ "sql": sql }))
        .expect("a DDL session clears the policy floor");
    assert_eq!(
        out["required_level"],
        json!("DDL"),
        "the RAISED level governs"
    );
    let narrow = &out["policy"]["Narrow"];
    assert_eq!(narrow["base_required_level"], json!("READ_WRITE"));
    assert_eq!(narrow["required_level"], json!("DDL"));
    assert_eq!(narrow["matched_rule_ids"], json!(["employees-need-ddl"]));
}

/// A predicate rule REWRITES the read and the rewritten candidate re-enters the
/// classifier (SEC-1). Row-level policy is only real if the WHERE clause actually
/// reaches Oracle — reporting it would not be enforcing it.
#[test]
fn a_predicate_rule_rewrites_the_read_that_reaches_the_database() {
    let state = Arc::new(ExecState::default());
    let dispatcher = policed_dispatcher(
        &state,
        sql_policy(vec![policy_rule(
            "tenant-scope",
            SqlPolicyVerb::Select,
            SqlPolicyEffectConfig::RequirePredicate {
                sql_fragment: "tenant_id = 42".to_owned(),
            },
        )]),
    );

    let out = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "SELECT id FROM app.employees" }),
        )
        .expect("a narrowed read still runs");
    let narrow = &out["policy"]["Narrow"];
    assert_eq!(narrow["predicates"][0]["rule_id"], json!("tenant-scope"));
    assert_eq!(
        narrow["predicates"][0]["sql_fragment"],
        json!("tenant_id = 42")
    );

    let queried = state.queried.lock().expect("query mutex").clone();
    assert!(
        queried
            .iter()
            .any(|sql| sql.contains("tenant_id = 42") && sql.to_uppercase().contains("WHERE")),
        "the predicate must reach Oracle — a policy that is reported but not \
         applied is not enforced: {queried:?}"
    );
}

/// One operator-defined read of `app.<table>`.
fn employees_tool_catalog(table: &str) -> CustomToolCatalog {
    let defs = oraclemcp_core::parse_tools_file(
        &r#"
            [[tool]]
            name = "app_employee_lookup"
            description = "Lookup an employee by id"
            sql = "SELECT id FROM app.employees WHERE id = :id"
            output_mode = "rows"

            [[tool.params]]
            name = "id"
            type = "integer"
            required = true
            description = "Employee id"
            "#
        .replace("app.employees", &format!("app.{table}")),
    )
    .expect("custom tool parses");
    CustomToolCatalog::new(
        oraclemcp_core::load_tools(
            &defs,
            &Classifier::engine_free_baseline(ClassifierConfig::new()),
            OperatingLevel::ReadOnly,
        )
        .expect("custom tool loads"),
    )
}

/// The row stream is a separate entry point, so it is checked separately: a
/// deny rule, a level floor and a synonym are refused before a stream opens.
#[test]
fn streaming_reads_meet_the_sql_policy() {
    for (table, effect, class) in [
        (
            "employees",
            SqlPolicyEffectConfig::Deny,
            ErrorClass::PolicyDenied,
        ),
        (
            "emp_syn",
            SqlPolicyEffectConfig::Deny,
            ErrorClass::PolicyDenied,
        ),
        (
            "employees",
            SqlPolicyEffectConfig::RequireLevel {
                level: OperatingLevel::Ddl,
            },
            ErrorClass::OperatingLevelTooLow,
        ),
    ] {
        let state = Arc::new(ExecState::default());
        let dispatcher = policed_dispatcher(
            &state,
            sql_policy(vec![policy_rule(
                "employee-reads",
                SqlPolicyVerb::Select,
                effect,
            )]),
        );
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("asupersync test runtime builds");
        let outcome = runtime.block_on(async {
            let cx = Cx::current().expect("block_on installs a current Cx");
            let (frames_tx, _frames_rx) = mpsc::channel(4);
            dispatcher
                .dispatch_stream(
                    &cx,
                    DispatchContext::default(),
                    "oracle_query",
                    json!({
                        "sql": format!("SELECT id FROM app.{table}"),
                        "streaming": true,
                    }),
                    frames_tx,
                )
                .await
        });
        match outcome {
            Outcome::Err(err) => assert_eq!(err.error_class, class, "{table}: {err:?}"),
            other => panic!("a governed stream should be refused, got {other:?}"),
        }
        assert!(
            !state
                .queried
                .lock()
                .expect("query mutex")
                .iter()
                .any(|sql| sql.contains(&format!("app.{table}"))),
            "{table}"
        );
    }
}

/// `order_note` is a column of `app.orders` only. Before that table is joined, Oracle
/// does not see the column and would call a function named `order_note`.
#[test]
fn an_on_condition_must_not_name_a_column_joined_later() {
    let run = |joins: &str| {
        let state = Arc::new(ExecState::default());
        let result = OracleDispatcher::new(Box::new(ExecRecordingMock::new(Arc::clone(&state))))
            .dispatch(
                "oracle_query",
                json!({ "sql": format!("SELECT e.id FROM app.employees e {joins}") }),
            );
        let ran = state
            .queried
            .lock()
            .expect("query mutex")
            .iter()
            .any(|sql| sql.contains("app.employees"));
        (result, ran)
    };
    let (refused, ran) =
        run("JOIN app.depts d ON d.id = order_note JOIN app.orders o ON o.id = e.id");
    let refused = refused.expect_err("order_note is not visible yet");
    assert_eq!(refused.error_class, ErrorClass::ObjectNotFound);
    assert!(refused.message.contains("ORDER_NOTE"), "{refused:?}");
    assert!(!ran);
    let (accepted, ran) =
        run("JOIN app.orders o ON o.id = order_note JOIN app.depts d ON d.id = e.id");
    accepted.expect("order_note is a column of a joined table");
    assert!(ran);
}

/// One call of every tool that returns application rows, each reading `table`.
fn application_reads_of(table: &str) -> Vec<(&'static str, Value)> {
    let read = format!("SELECT id FROM app.{table}");
    vec![
        ("oracle_query", json!({ "sql": read })),
        (
            "oracle_sample_rows",
            json!({ "owner": "APP", "table": table }),
        ),
        (
            "oracle_read_clob",
            json!({
                "owner": "APP", "table": table, "clob_column": "BODY",
                "pk_column": "ID", "pk_value": "1",
            }),
        ),
        (
            "oracle_diff",
            json!({ "sql": read, "scn_a": 1, "scn_b": 2, "key": ["ID"] }),
        ),
        (
            "oracle_preview_dml",
            json!({
                "sql": "UPDATE app.orders SET name = name WHERE id = 1",
                "witness": read,
            }),
        ),
        ("app_employee_lookup", json!({ "id": 1 })),
    ]
}

/// Every call must be refused with `class` before any SQL naming `table` runs.
fn assert_reads_refused(
    table: &str,
    calls: Vec<(&'static str, Value)>,
    effect: &SqlPolicyEffectConfig,
    class: ErrorClass,
) {
    for (tool, args) in calls {
        let state = Arc::new(ExecState::default());
        let dispatcher = OracleDispatcher::new_switchable_with_custom_tools(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".to_owned()),
            read_write_level(),
            Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
            employees_tool_catalog(table),
            None,
        )
        .with_sql_policy(Some(sql_policy(vec![policy_rule(
            "employee-reads",
            SqlPolicyVerb::Select,
            effect.clone(),
        )])));

        let error = dispatcher
            .dispatch(tool, args)
            .expect_err("the rule governs reading app.employees");
        assert_eq!(error.error_class, class, "{tool}: {error:?}");
        let queried = state.queried.lock().expect("query mutex").clone();
        let read = format!("app.{table}");
        assert!(
            !queried
                .iter()
                .any(|sql| sql.to_ascii_lowercase().replace('"', "").contains(&read)),
            "{tool} must refuse before application SQL: {queried:?}"
        );
        assert!(
            executed_statements(&state)
                .iter()
                .all(|sql| !sql.contains("UPDATE")),
            "{tool}"
        );
    }
}

/// Every tool that returns application rows meets the same policy as
/// `oracle_query`: naming the table through another tool, or only inside a
/// subquery, is not a way around a rule.
#[test]
fn a_deny_rule_governs_every_application_read() {
    let mut calls = application_reads_of("employees");
    calls.push((
        "oracle_query",
        json!({ "sql": "SELECT id FROM app.orders WHERE id IN (SELECT id FROM app.employees)" }),
    ));
    assert_reads_refused(
        "employees",
        calls,
        &SqlPolicyEffectConfig::Deny,
        ErrorClass::PolicyDenied,
    );
}

/// A `require_level` floor binds reads too, although every read is READ_ONLY to
/// the classifier.
#[test]
fn a_level_floor_governs_every_application_read() {
    assert_reads_refused(
        "employees",
        application_reads_of("employees"),
        &SqlPolicyEffectConfig::RequireLevel {
            level: OperatingLevel::Ddl,
        },
        ErrorClass::OperatingLevelTooLow,
    );
}

/// The floor counts also where the first look at the text already takes the
/// statement for more than a read: `app.employees.id` could be a package call.
#[test]
fn a_level_floor_governs_a_diff_whose_text_looks_like_a_write() {
    let state = Arc::new(ExecState::default());
    let error = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        SessionLevelState::new(OperatingLevel::ReadWrite, false),
    )
    .with_sql_policy(Some(sql_policy(vec![policy_rule(
        "employee-reads",
        SqlPolicyVerb::Select,
        SqlPolicyEffectConfig::RequireLevel {
            level: OperatingLevel::ReadWrite,
        },
    )])))
    .dispatch(
        "oracle_diff",
        json!({
            "sql": "SELECT app.employees.id FROM employees",
            "scn_a": 1, "scn_b": 2, "key": ["ID"],
        }),
    )
    .expect_err("the session is READ_ONLY");
    assert_eq!(
        error.error_class,
        ErrorClass::OperatingLevelTooLow,
        "{error:?}"
    );
}

/// `app.emp_syn` is a synonym for `app.employees`: the rule names the table, so
/// reading it through the synonym is refused rather than left unmatched.
#[test]
fn a_synonym_does_not_hide_a_governed_table_from_the_policy() {
    assert_reads_refused(
        "emp_syn",
        application_reads_of("emp_syn"),
        &SqlPolicyEffectConfig::Deny,
        ErrorClass::PolicyDenied,
    );

    // A synonym for an object no rule names stays readable.
    let state = Arc::new(ExecState::default());
    policed_dispatcher(
        &state,
        sql_policy(vec![policy_rule(
            "employee-reads",
            SqlPolicyVerb::Select,
            SqlPolicyEffectConfig::Deny,
        )]),
    )
    .dispatch(
        "oracle_query",
        json!({ "sql": "SELECT id FROM app.ord_syn" }),
    )
    .expect("no rule governs app.orders");
}

/// The same for writes, where an updatable view would hide the table as well.
#[test]
fn a_synonym_or_view_does_not_hide_a_governed_write_target() {
    let policy = || {
        sql_policy(vec![policy_rule(
            "no-employee-updates",
            SqlPolicyVerb::Update,
            SqlPolicyEffectConfig::Deny,
        )])
    };
    for tool in ["oracle_execute", "oracle_preview_dml"] {
        for (target, refused) in [
            ("app.emp_syn", true),
            ("emp_syn", true),
            ("emp_pub", true),
            ("app.emp_view", true),
            // A view named like a table of the current schema: the table must not
            // stand in for it.
            ("rpt.orders", true),
            // A remote table, named plainly and with a connection qualifier.
            ("app.orders@link", true),
            ("app.orders@link@qualifier", true),
            ("app.ord_syn", false),
            ("app.orders", false),
        ] {
            let state = Arc::new(ExecState::default());
            let result = policed_dispatcher(&state, policy()).dispatch(
                tool,
                json!({ "sql": format!("UPDATE {target} SET name = name WHERE id = 1") }),
            );
            let ran = executed_statements(&state)
                .iter()
                .any(|sql| sql.contains("UPDATE"));
            assert_eq!(ran, !refused, "{tool} {target}: {result:?}");
            if refused {
                assert_eq!(
                    result.expect_err("refused").error_class,
                    ErrorClass::PolicyDenied,
                    "{tool} {target}"
                );
            } else {
                result.unwrap_or_else(|error| panic!("{tool} {target}: {error:?}"));
            }
        }
    }
}

/// The dry run really executes, so a rule that denies the write denies its
/// preview, also when the rule's table is only read in a subquery.
#[test]
fn a_deny_rule_governs_the_dml_preview() {
    for (verb, sql) in [
        (
            SqlPolicyVerb::Delete,
            "DELETE FROM app.employees WHERE id = 1",
        ),
        (
            SqlPolicyVerb::Select,
            "DELETE FROM app.orders WHERE id IN (SELECT id FROM app.employees)",
        ),
    ] {
        let state = Arc::new(ExecState::default());
        let dispatcher = policed_dispatcher(
            &state,
            sql_policy(vec![policy_rule("deny", verb, SqlPolicyEffectConfig::Deny)]),
        );
        let error = dispatcher
            .dispatch("oracle_preview_dml", json!({ "sql": sql }))
            .expect_err("a denied statement is not dry-run either");
        assert_eq!(error.error_class, ErrorClass::PolicyDenied, "{sql}");
        assert!(executed_statements(&state).is_empty(), "{sql}");
    }
}

/// A row predicate reaches the database through every tool that returns rows.
#[test]
fn a_predicate_rule_narrows_every_application_read() {
    let policed = |state: &Arc<ExecState>| {
        OracleDispatcher::new_switchable_with_custom_tools(
            Box::new(ExecRecordingMock::new(Arc::clone(state))),
            Some("dev".to_owned()),
            read_write_level(),
            Arc::new(|_cx, _profile| Box::pin(async move { Ok(session_bundle(OneRowMock)) })),
            employees_tool_catalog("employees"),
            None,
        )
        .with_sql_policy(Some(sql_policy(vec![policy_rule(
            "tenant-scope",
            SqlPolicyVerb::Select,
            SqlPolicyEffectConfig::RequirePredicate {
                sql_fragment: "tenant_id = 42".to_owned(),
            },
        )])))
    };
    for (tool, args) in application_reads_of("employees") {
        let state = Arc::new(ExecState::default());
        let result = policed(&state).dispatch(tool, args);
        // The double has no LOB row to return.
        if tool != "oracle_read_clob" {
            result.expect("a narrowed read still runs");
        }
        let queried = state.queried.lock().expect("query mutex").clone();
        let reads = queried
            .iter()
            .filter(|sql| {
                sql.to_ascii_lowercase()
                    .replace('"', "")
                    .contains("from app.employees")
            })
            .collect::<Vec<_>>();
        assert!(!reads.is_empty(), "{tool} read the table: {queried:?}");
        assert!(
            reads.iter().all(|sql| sql.contains("tenant_id = 42")),
            "{tool}: {reads:?}"
        );
    }
}

/// A cross-database diff reads each side under that side's own policy.
#[test]
fn a_fleet_diff_applies_each_profiles_own_policy() {
    let config = format!(
        "{FLEET_CONFIG}\n{}",
        r#"
    [profiles.sql_policy]
    version = 1

    [[profiles.sql_policy.rules]]
    id = "no-orders"
    match = { schema = "APP", object = "ORDERS", verb = "select" }
    effect = { kind = "deny" }
"#
    );
    let error = fleet_dispatcher(
        &config,
        McpExposurePolicy::AllowAll,
        vec![
            ("prod", FleetLane::Rows(vec![("1", "same")])),
            ("staging", FleetLane::Rows(vec![("1", "same")])),
        ],
        Arc::new(Mutex::new(Vec::new())),
    )
    .dispatch("oracle_diff", cross_db_args())
    .expect_err("staging denies the compared table");
    assert_eq!(error.error_class, ErrorClass::PolicyDenied);
    assert!(error.message.contains("staging"), "{error:?}");
}

/// A policy can never admit what the base classifier refuses. It is a
/// restriction; it has no power to grant.
#[test]
fn a_policy_can_never_admit_what_the_classifier_refuses() {
    let state = Arc::new(ExecState::default());
    // A rule that matches nothing here, and could only ever tighten anyway.
    let dispatcher = policed_dispatcher(
        &state,
        sql_policy(vec![policy_rule(
            "irrelevant",
            SqlPolicyVerb::Select,
            SqlPolicyEffectConfig::RequireLevel {
                level: OperatingLevel::ReadOnly,
            },
        )]),
    );

    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "BEGIN EXECUTE IMMEDIATE 'DROP TABLE t'; END;", "commit": true }),
        )
        .expect_err("the classifier refuses this, and no policy can undo that");
    assert!(
        matches!(
            error.error_class,
            ErrorClass::ForbiddenStatement | ErrorClass::PolicyDenied
        ),
        "unexpected class {:?}",
        error.error_class
    );
    assert!(state.executed.lock().expect("exec mutex").is_empty());

    // A read keeps the classifier's reason as well.
    let error = dispatcher
        .dispatch(
            "oracle_query",
            json!({ "sql": "BEGIN EXECUTE IMMEDIATE 'DROP TABLE t'; END;" }),
        )
        .expect_err("the classifier refuses this");
    assert_eq!(
        error.error_class,
        ErrorClass::ForbiddenStatement,
        "{error:?}"
    );
}

/// A policy evaluation error REFUSES. A policy that failed to load is not a
/// policy that does not apply — running unpoliced because the operator's
/// restriction did not parse is the whole bug this bead exists to close.
#[test]
fn a_policy_evaluation_error_refuses_rather_than_falling_open() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    )
    // An unknown grammar version: this policy cannot be evaluated.
    .with_sql_policy(Some(SqlPolicyConfig {
        version: 99,
        rules: Vec::new(),
    }));

    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "UPDATE app.employees SET name = name WHERE id = 1" }),
        )
        .expect_err("an unevaluatable policy must refuse, never fall open");
    assert_eq!(error.error_class, ErrorClass::PolicyDenied);
    let tightening = error
        .structured_reason
        .as_ref()
        .and_then(|reason| reason.policy_tightening.clone())
        .expect("the refusal carries its proof");
    assert_eq!(tightening["Deny"]["reason"], json!("invalid_policy"));
    assert!(state.executed.lock().expect("exec mutex").is_empty());
}

/// With no policy configured nothing changes, and the response makes no claim:
/// silence is not a clean bill of health, and the console renders it as
/// "not reported" rather than "no policy applied".
#[test]
fn no_policy_configured_leaves_the_response_and_the_statement_untouched() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".to_owned()),
        read_write_level(),
    );
    let out = dispatcher
        .dispatch(
            "oracle_execute",
            json!({ "sql": "UPDATE app.employees SET name = name WHERE id = 1" }),
        )
        .expect("an unpoliced profile behaves exactly as before");
    assert_eq!(out["executed"], json!(true));
    assert!(out.get("policy").is_none(), "no policy, no claim");
}

// ===================================================================
// F-LOW DI4 — compatibility-grant eviction must be by AGE, not by
// whatever HashMap iteration order happens to yield
// ===================================================================

/// The defect was `keys().next()`: arbitrary `HashMap` order, so a grant issued
/// seconds ago could be evicted while an older one survived.
///
/// The keys here are chosen to INVERT the age order lexically — the oldest
/// grant has the lexicographically last key and the newest has the first — so a
/// selection that follows key order (or any order uncorrelated with age) picks
/// the wrong entry. Sixteen entries make an accidental agreement with arbitrary
/// order vanishingly unlikely, and the assertion names the exact key.
#[test]
fn compatibility_grant_eviction_picks_the_oldest_not_map_order() {
    use std::time::Duration;

    let base = Instant::now() + Duration::from_secs(600);
    let mut grants: HashMap<String, ExecuteApprovedGrant> = HashMap::new();
    for age in 0..16u64 {
        // age 0 = OLDEST (earliest expiry) and gets the LAST key lexically.
        let key = format!("k{:02}", 15 - age);
        grants.insert(
            key,
            ExecuteApprovedGrant {
                sql: format!("select {age} from dual"),
                required_level: OperatingLevel::ReadWrite,
                active_profile: None,
                expires_at: base + Duration::from_secs(age),
            },
        );
    }

    assert_eq!(
        oldest_execute_approved_key(&grants).as_deref(),
        Some("k15"),
        "eviction must select the earliest-expiring (oldest) grant, not map order"
    );

    // Draining repeatedly must keep walking oldest-first, never revisiting.
    let mut order = Vec::new();
    while let Some(key) = oldest_execute_approved_key(&grants) {
        grants.remove(&key);
        order.push(key);
    }
    let expected: Vec<String> = (0..16).map(|age| format!("k{:02}", 15 - age)).collect();
    assert_eq!(
        order, expected,
        "repeated eviction must proceed strictly oldest-first"
    );
}

#[test]
fn compatibility_grant_eviction_is_a_no_op_on_an_empty_store() {
    let grants: HashMap<String, ExecuteApprovedGrant> = HashMap::new();
    assert_eq!(
        oldest_execute_approved_key(&grants),
        None,
        "an empty store must yield no eviction candidate, so prune breaks instead of looping"
    );
}

/// DI2 — the witness page is clamped, including at the inputs a conforming
/// client never sends. `oracle_preview_dml` used to copy `args.max_rows`
/// straight into `QueryCaps`, so a caller could ask a dry run to materialize an
/// unbounded page: Oracle work and server memory proportional to whatever
/// number reached the wire, from the one tool whose job is to show a SAMPLE.
#[test]
fn preview_witness_max_rows_is_clamped_at_the_query_ceiling() {
    // Negative acceptance: usize-scale and over-cap requests cannot produce an
    // over-cap fetch.
    assert_eq!(
        preview_witness_max_rows(Some(usize::MAX)),
        MAX_QUERY_MAX_ROWS
    );
    assert_eq!(preview_witness_max_rows(Some(100_000)), MAX_QUERY_MAX_ROWS);
    assert_eq!(
        preview_witness_max_rows(Some(MAX_QUERY_MAX_ROWS + 1)),
        MAX_QUERY_MAX_ROWS
    );

    // The schema forbids 0, which is exactly why the runtime must not trust it:
    // a zero page would make the witness silently useless rather than refused.
    assert_eq!(preview_witness_max_rows(Some(0)), 1);

    // Positive acceptance: 1 and the default keep their existing meaning
    // exactly, so the clamp changes no well-formed call.
    assert_eq!(preview_witness_max_rows(Some(1)), 1);
    assert_eq!(
        preview_witness_max_rows(None),
        QueryCaps::default().max_rows,
        "omitting max_rows must still mean the profile page size"
    );
    assert_eq!(
        preview_witness_max_rows(Some(MAX_QUERY_MAX_ROWS)),
        MAX_QUERY_MAX_ROWS,
        "a request exactly at the ceiling is honoured, not cut to ceiling-1"
    );
}

/// The published schema and the runtime clamp must name the SAME ceiling. A
/// schema advertising a bound the runtime does not enforce is the defect DI2
/// started as; a runtime bound the schema does not advertise sends callers into
/// silent truncation. This fails if either side moves alone.
#[test]
fn preview_dml_schema_publishes_the_enforced_row_ceiling() {
    let registry = crate::registry::tool_registry();
    let tool = registry
        .tools
        .iter()
        .find(|t| t.name == "oracle_preview_dml")
        .expect("oracle_preview_dml is registered");
    let schema = tool
        .input_schema
        .as_ref()
        .expect("oracle_preview_dml publishes an input schema");
    let published = schema["properties"]["max_rows"]["maximum"]
        .as_u64()
        .expect("oracle_preview_dml must publish a finite max_rows maximum");
    assert_eq!(
        published as usize, MAX_QUERY_MAX_ROWS,
        "the advertised max_rows ceiling drifted from the one the dispatcher enforces"
    );
    let minimum = schema["properties"]["max_rows"]["minimum"]
        .as_u64()
        .expect("max_rows keeps its minimum");
    assert_eq!(minimum, 1);
}

/// DI6 — a checkpoint or undo that Oracle already accepted is a TERMINAL effect,
/// so a deadline expiring after the database answered must not report a
/// retryable cancellation for work that is done. A caller who retries after
/// `Cancelled` would re-establish a savepoint, or re-roll-back a workspace that
/// has already moved.
#[test]
fn successful_checkpoint_and_undo_are_terminal_effects() {
    let checkpoint = json!({
        "checkpoint": "cp1",
        "statement": "SAVEPOINT cp1",
        "workspace": {"checkpoints": ["cp1"]},
        "next_step": "…",
    });
    assert!(
        response_reports_terminal_effect("oracle_checkpoint", &checkpoint),
        "an established SAVEPOINT has already changed transaction state"
    );

    let undo_named = json!({
        "undone_to": "cp1",
        "statement": "ROLLBACK TO SAVEPOINT cp1",
        "discarded_statements": [],
        "released_checkpoints": [],
        "workspace": {"checkpoints": []},
    });
    assert!(
        response_reports_terminal_effect("oracle_undo_to", &undo_named),
        "a taken ROLLBACK TO SAVEPOINT has already changed transaction state"
    );

    // The subtle one: a FULL rollback names no checkpoint, so `undone_to` is
    // null. It is also the call that discarded the most state, so an
    // implementation keying on `undone_to` being non-null would wave through
    // precisely the largest effect.
    let undo_all = json!({
        "undone_to": Value::Null,
        "statement": "ROLLBACK",
        "discarded_statements": ["UPDATE t SET c = 1"],
        "released_checkpoints": ["cp1"],
        "workspace": {"checkpoints": []},
        "next_step": "…",
    });
    assert!(
        response_reports_terminal_effect("oracle_undo_to", &undo_all),
        "a full ROLLBACK discards the whole workspace; null undone_to means \
         'no named target', not 'nothing happened'"
    );
}

/// The other half of DI6: widening the terminal set must not swallow calls that
/// are still safely cancellable. A preview rolls itself back and leaves nothing
/// behind, and a body that never reached the database has no effect to preserve.
#[test]
fn previews_and_effectless_bodies_stay_cancellable() {
    let preview = json!({
        "previewed": true,
        "rolled_back": true,
        "committed": false,
        "rows_affected": 3,
    });
    assert!(
        !response_reports_terminal_effect("oracle_preview_dml", &preview),
        "a preview undoes itself; it must remain cancellable"
    );

    // A checkpoint body without the field the handler sets on success is not a
    // success, so it must not be preserved as though Oracle had accepted it.
    let not_a_checkpoint = json!({ "workspace": {"checkpoints": []} });
    assert!(
        !response_reports_terminal_effect("oracle_checkpoint", &not_a_checkpoint),
        "only a response carrying the established checkpoint counts as terminal"
    );
    let not_an_undo = json!({ "workspace": {"checkpoints": []} });
    assert!(
        !response_reports_terminal_effect("oracle_undo_to", &not_an_undo),
        "only a response carrying the executed statement counts as terminal"
    );
}
#[test]
fn operator_edition_success_is_terminal_after_deadline() {
    let tool = oraclemcp_core::server::OPERATOR_EDITION_INTERNAL_DISPATCH;
    assert!(response_reports_terminal_effect(
        tool,
        &serde_json::json!({"status": "applied", "edition": "SYNTHETIC_CHILD"})
    ));
    assert!(!response_reports_terminal_effect(
        tool,
        &serde_json::json!({"status": "preview", "edition": "SYNTHETIC_CHILD"})
    ));
}

#[test]
fn opted_in_edition_anti_bypass_refuses_before_any_oracle_connection_call() {
    let cases = [
        (
            "oracle_execute",
            json!({"sql":"ALTER SESSION SET EDITION = child"}),
        ),
        (
            "oracle_execute",
            json!({"sql":"ALTER/**/SESSION SET CURRENT_SCHEMA=APP EDITION=child"}),
        ),
        (
            "oracle_execute",
            json!({"sql":"CREATE OR REPLACE FUNCTION app.f RETURN NUMBER IS BEGIN RETURN 1; END;"}),
        ),
        ("oracle_execute", json!({"sql":"DROP VIEW app.v"})),
        (
            "oracle_execute",
            json!({"sql":"ALTER PACKAGE app.p COMPILE BODY"}),
        ),
        (
            "oracle_create_or_replace",
            json!({"source_code":"CREATE OR REPLACE VIEW app.v AS SELECT 1 n FROM dual"}),
        ),
        (
            "create_or_replace",
            json!({"source_code":"CREATE OR REPLACE VIEW app.v AS SELECT 1 n FROM dual"}),
        ),
        ("deploy_ddl", json!({"ddl":"DROP PROCEDURE app.p"})),
        (
            "oracle_compile_object",
            json!({"object_type":"PACKAGE","name":"P"}),
        ),
        (
            "compile_with_warnings",
            json!({"object_type":"PACKAGE","object_name":"P"}),
        ),
        (
            "oracle_patch_source",
            json!({"object_type":"PACKAGE BODY","name":"P","old_text":"old","new_text":"new"}),
        ),
        ("oracle_preview_sql", json!({"sql":"DROP TYPE app.t"})),
        ("execute_approved", json!({"sql":"DROP SYNONYM app.s"})),
        ("execute_approved", json!({"token":"edition-preview-token"})),
        (
            "execute_approved",
            json!({"sql":"", "token":"edition-preview-token"}),
        ),
        ("app_replace_view", json!({})),
    ];
    for (tool, args) in cases {
        let calls = Arc::new(AtomicUsize::new(0));
        let config = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name="edition-work"
            connect_string="localhost:1521/fake"
            max_level="DDL"
            edition_change_requests=true
        "#,
        )
        .unwrap();
        let mut dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ZeroCallOracleConnection {
                calls: calls.clone(),
            }),
            Some("edition-work".into()),
            SessionLevelState::new(OperatingLevel::Ddl, false),
        )
        .with_profile_drain_state(ProfileDrainState::from_config(config));
        let definitions = oraclemcp_core::parse_tools_file(
            r#"
            [[tool]]
            name="app_replace_view"
            description="Synthetic code replacement"
            sql="CREATE OR REPLACE VIEW app.v AS SELECT 1 n FROM dual"
        "#,
        )
        .unwrap();
        let loaded =
            oraclemcp_core::load_tools(&definitions, &DEFAULT_CLASSIFIER, OperatingLevel::Ddl)
                .unwrap();
        let state = dispatcher.state.get_mut().unwrap();
        state.custom_catalog = ActiveCustomCatalog::new(1, CustomToolCatalog::new(loaded));
        state.execute_approved_tokens.insert(
            "edition-preview-token".into(),
            ExecuteApprovedGrant {
                sql: "DROP VIEW app.v".into(),
                required_level: OperatingLevel::Ddl,
                active_profile: Some("edition-work".into()),
                expires_at: Instant::now() + Duration::from_secs(60),
            },
        );
        let error = dispatcher.dispatch(tool, args).expect_err(tool);
        assert_eq!(
            error.error_class,
            ErrorClass::ForbiddenStatement,
            "{tool}: {error:?}"
        );
        assert_eq!(
            serde_json::to_value(&error).unwrap()["structured_reason"]["category"],
            "USE_CHANGE_REQUEST",
            "{tool}: {error:?}"
        );
        assert!(
            error
                .next_steps
                .iter()
                .any(|step| step.contains("oracle_change_request"))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "{tool} reached Oracle");
    }
}

#[test]
fn operator_edition_opt_out_rechecks_current_profile_before_any_connection_call() {
    let config = |enabled: bool| {
        OracleMcpConfig::from_toml_str(&format!(
            r#"
            [[profiles]]
            name="edition-work"
            connect_string="localhost:1521/fake"
            max_level="ADMIN"
            edition_change_requests={enabled}
        "#
        ))
        .unwrap()
    };
    let before = config(true);
    let after = config(false);
    let drain = ProfileDrainState::from_config(before.clone());
    let calls = Arc::new(AtomicUsize::new(0));
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ZeroCallOracleConnection {
            calls: Arc::clone(&calls),
        }),
        Some("edition-work".into()),
        SessionLevelState::new(OperatingLevel::Admin, false),
    )
    .with_profile_drain_state(drain.clone());
    let runtime = RuntimeBuilder::current_thread().build().unwrap();
    let enabled = || {
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            dispatcher
                .surface_state_with_cx(&cx, DispatchContext::default(), McpSurfaceDetail::LevelOnly)
                .await
                .unwrap()
                .edition_change_requests
        })
    };
    assert!(enabled());
    drain
        .apply_config_reload_plan(
            &oraclemcp_config::ConfigReloadPlan::between(&before, &after),
            &before,
            &after,
        )
        .unwrap();
    // The lane still holds its old opted-in snapshot. Current accepted policy
    // must win rather than letting that lease retain edition authority.
    assert!(!enabled());
    let error = dispatcher
        .dispatch(
            oraclemcp_core::server::OPERATOR_EDITION_INTERNAL_DISPATCH,
            json!({"profile":"edition-work", "edition":"SYNTHETIC_CHILD"}),
        )
        .expect_err("current opt-out must override an earlier edition request");
    assert_eq!(error.error_class, ErrorClass::PolicyDenied);
    assert!(error.message.contains("edition_change_requests"));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[test]
fn preview_dml_sandbox_not_applicable_below_level() {
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new(Box::new(ExecRecordingMock::new(Arc::clone(&state))));
    let result = dispatcher
        .dispatch(
            "oracle_preview_dml",
            json!({"sql":"UPDATE APP.T SET C=1 WHERE ID=1"}),
        )
        .unwrap();
    assert_eq!(
        result["sandbox"],
        json!({"status":"not_applicable","reason":"level_below_required"})
    );
    assert_eq!(result["previewed"], false);
    assert!(executed_statements(&state).is_empty());
    assert_eq!(
        state.rollbacks.load(Ordering::SeqCst),
        0,
        "backstop was not cleared"
    );
}

#[test]
fn preview_dml_sandbox_not_applicable_untrusted_triggers() {
    let state = Arc::new(ExecState::default());
    state
        .mutation_catalog_unreadable
        .store(true, Ordering::SeqCst);
    let dispatcher = workspace_dispatcher(&state);
    let result = dispatcher
        .dispatch(
            "oracle_preview_dml",
            json!({"sql":"UPDATE APP.T SET C=1 WHERE ID=1"}),
        )
        .unwrap();
    assert_eq!(
        result["sandbox"],
        json!({"status":"not_applicable","reason":"untrusted_triggers"})
    );
    assert!(result.get("rows_affected").is_none(), "unknown is not zero");
    assert!(executed_statements(&state).is_empty());
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

#[test]
fn preview_dml_sandbox_not_applicable_sequence() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    let result = dispatcher
        .dispatch(
            "oracle_preview_dml",
            json!({"sql":"INSERT INTO APP.T (ID) VALUES (APP.SEQ.NEXTVAL)"}),
        )
        .unwrap();
    assert_eq!(
        result["sandbox"],
        json!({"status":"not_applicable","reason":"untrusted_triggers"})
    );
    assert!(executed_statements(&state).is_empty());
}

#[test]
fn execute_returns_observed_rows() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    let result = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":"UPDATE APP.T SET C=1 WHERE ID=1"}),
        )
        .unwrap();
    assert_eq!(result["observed_rows"], 3);
    assert_eq!(result["rolled_back"], true);
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 1);
}

#[test]
fn guarded_count_callback_predicate_refuses_preview_without_oracle_io() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    let error = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({
                "sql":"UPDATE APP.T SET C=1 WHERE APP.SCORE(ID)=1"
            }),
        )
        .unwrap_err();
    assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    let detail = error.impact_decisive.unwrap();
    assert_eq!(
        (detail.field.as_str(), detail.reason.as_str()),
        ("rows", "hard_parse_callbacks")
    );
    assert!(state.queried.lock().unwrap().is_empty());
    assert!(state.executed.lock().unwrap().is_empty());
    assert_eq!(state.describe_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    assert_eq!(state.rollbacks.load(Ordering::SeqCst), 0);
}

#[test]
fn guarded_count_rechecks_optimizer_metadata_before_preview_and_apply() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    let sql = "DELETE FROM APP.T WHERE ID=1";
    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({"sql":sql}))
        .unwrap();
    let token = preview["execute_confirmation"]["confirm"].as_str().unwrap();
    assert!(
        state
            .queried
            .lock()
            .unwrap()
            .iter()
            .any(|q| q.contains("impact_probe") && q.contains("SELECT COUNT(*)"))
    );
    let associations = CatalogQueryId::HardParseAssociations.spec().sql;
    for (tool, args, catalog) in [
        (
            "oracle_preview_sql",
            json!({"sql":sql}),
            Err(DbError::Query("ORA-01031: catalog unavailable".into())),
        ),
        (
            "oracle_execute",
            json!({"sql":sql,"confirm":token}),
            Ok(vec![semantic_row(&[
                ("STATSTYPE_SCHEMA", Some("APP")),
                ("STATSTYPE_NAME", Some("STATS")),
            ])]),
        ),
    ] {
        state
            .impact_catalog_reads
            .lock()
            .unwrap()
            .insert(associations, catalog);
        state.queried.lock().unwrap().clear();
        let err = dispatcher.dispatch(tool, args).unwrap_err();
        assert_eq!(err.error_class, ErrorClass::ImpactDecisiveUnavailable);
        assert_eq!(err.statement_outcome, Some(StatementOutcome::NotStarted));
        let detail = err.impact_decisive.unwrap();
        assert_eq!(
            (detail.field.as_str(), detail.reason.as_str()),
            ("rows", "hard_parse_callbacks")
        );
        let queries = state.queried.lock().unwrap();
        assert!(queries.iter().any(|q| q == associations));
        assert!(
            !queries
                .iter()
                .any(|q| q.contains("impact_probe") && q.contains("SELECT COUNT(*)"))
        );
        assert!(!executed_statements(&state).iter().any(|s| s.contains(sql)));
    }
}

#[test]
fn decisive_snapshot_rows_display_estimated_but_mint_and_drift_are_checked() {
    let state = Arc::new(ExecState::default());
    *state.impact_count.lock().unwrap() = Some(7);
    let dispatcher = workspace_dispatcher(&state);
    let sql = "UPDATE APP.T SET C=1 WHERE ID=1";
    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
        .unwrap();
    assert_eq!(preview["impact"]["rows"]["status"], "estimated");
    assert_eq!(preview["impact"]["rows"]["value"]["value"], 7);
    assert_eq!(
        preview["impact"]["binding"]["decisive"]["action_fields"]["rows"]["status"],
        "computed"
    );
    let token = preview["execute_confirmation"]["confirm"]
        .as_str()
        .expect("complete inputs mint a token");
    *state.impact_count.lock().unwrap() = Some(8);
    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":sql,"commit":true,"confirm":token}),
        )
        .unwrap_err();
    assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    assert!(
        !executed_statements(&state)
            .iter()
            .any(|statement| statement.contains(sql))
    );
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    *state.impact_count.lock().unwrap() = Some(7);
    let applied = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":sql,"commit":true,"confirm":token}),
        )
        .unwrap();
    assert_eq!(applied["observed_rows"], 3);
    assert_eq!(state.commits.load(Ordering::SeqCst), 1);
}

#[test]
fn decisive_unavailable_count_refuses_mint_and_apply_before_candidate() {
    let state = Arc::new(ExecState::default());
    *state.impact_read_error.lock().unwrap() =
        Some(DbError::Query("ORA-01031: count unavailable".into()));
    let dispatcher = workspace_dispatcher(&state);
    let sql = "UPDATE APP.T SET C=1 WHERE ID=1";
    for (tool, args) in [
        ("oracle_preview_sql", json!({"sql":sql,"commit":true})),
        ("oracle_execute", json!({"sql":sql})),
    ] {
        let error = dispatcher.dispatch(tool, args).unwrap_err();
        assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
        assert_eq!(error.impact_decisive.as_ref().unwrap().field, "rows");
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    }
    assert!(
        !executed_statements(&state)
            .iter()
            .any(|statement| statement.contains(sql))
    );
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

#[test]
fn no_preview_reports_not_wired() {
    fn has_not_wired(value: &Value) -> bool {
        match value {
            Value::String(value) => value == "not_wired",
            Value::Array(values) => values.iter().any(has_not_wired),
            Value::Object(values) => values.values().any(has_not_wired),
            _ => false,
        }
    }
    let dispatcher = OracleDispatcher::new(Box::new(SourceLookupMock));
    let mut covered = 0;
    for descriptor in tool_registry().tools {
        if !descriptor
            .output_schema
            .as_ref()
            .is_some_and(|schema| schema.pointer("/properties/impact").is_some())
        {
            continue;
        }
        use oraclemcp_core::tools::ApprovalAction;
        if descriptor.approval_action == Some(ApprovalAction::GrantCreate) {
            assert_eq!(descriptor.name, "oracle_request_grant");
            assert!(!has_not_wired(&request_grant::preview_for_registry()));
            covered += 1;
            continue;
        }
        let args = match descriptor
            .approval_action
            .expect("preview has approval metadata")
        {
            ApprovalAction::ExecuteStatement => {
                if descriptor
                    .input_schema
                    .as_ref()
                    .is_some_and(|schema| schema.pointer("/properties/ddl").is_some())
                {
                    json!({"ddl":"ALTER TABLE APP.T ADD N NUMBER"})
                } else {
                    json!({"sql":"UPDATE APP.T SET C=1 WHERE ID=1"})
                }
            }
            ApprovalAction::CompileObject => {
                json!({"owner":"APP","name":"EMP_API","object_type":"PACKAGE BODY"})
            }
            ApprovalAction::CreateOrReplace => {
                json!({"source_code":"CREATE OR REPLACE PROCEDURE APP.P AS BEGIN NULL; END;"})
            }
            ApprovalAction::PatchSource => {
                json!({"owner":"APP","name":"EMP_API","object_type":"PACKAGE BODY","old_text":"NULL","new_text":"NULL"})
            }
            ApprovalAction::SetSessionLevel => json!({"level":"READ_WRITE","ttl_seconds":60}),
            other => panic!("unhandled registered approval preview {other:?}"),
        };
        let mut args = args;
        if descriptor.approval_action == Some(ApprovalAction::PatchSource)
            && descriptor
                .input_schema
                .as_ref()
                .is_some_and(|schema| schema.pointer("/properties/object_type").is_none())
        {
            args =
                json!({"owner":"APP","name":"EMP_V","old_text":"SELECT 1","new_text":"SELECT 2"});
        }
        if let (Some(args), Some(properties)) = (
            args.as_object_mut(),
            descriptor
                .input_schema
                .as_ref()
                .and_then(|schema| schema.get("properties"))
                .and_then(Value::as_object),
        ) {
            args.retain(|key, _| properties.contains_key(key));
        }
        let preview = dispatcher
            .dispatch(&descriptor.name, args)
            .unwrap_or_else(|error| panic!("{}: {error:?}", descriptor.name));
        assert!(!has_not_wired(&preview), "{}", descriptor.name);
        covered += 1;
    }
    assert!(covered > 0);
}

fn masked_count_preview(state: &Arc<ExecState>) -> OracleDispatcher {
    use oraclemcp_audit::{Auditor, MemoryAuditSink, SigningKey};
    OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(state))),
        Some("free23".into()),
        read_write_level(),
    )
    .with_result_masking_policy(Some(ResultMaskingPolicy::new(Vec::new(), true)))
    .with_auditor(Arc::new(Auditor::new(
        Box::new(MemoryAuditSink::new()),
        SigningKey::new("impact-test", vec![7; 32]).unwrap(),
    )))
}

#[test]
fn impact_count_probe_binds_masked_number_without_disclosing_it() {
    let state = Arc::new(ExecState::default());
    *state.impact_count.lock().unwrap() = Some(731);
    let dispatcher = masked_count_preview(&state);
    let args = json!({"sql":"UPDATE APP.T SET C=1 WHERE ID=1","commit":true});
    let preview = dispatcher
        .dispatch("oracle_preview_sql", args.clone())
        .unwrap();
    assert_eq!(
        preview["impact"]["rows"],
        json!({"status":"unavailable","reason":"policy_denied"})
    );
    let impact: oraclemcp_guard::ImpactV1 =
        serde_json::from_value(preview["impact"].clone()).unwrap();
    assert!(matches!(
        impact.binding.decisive.action_fields
            [&oraclemcp_guard::impact_binding::DecisiveField::Rows],
        FieldStatus::Computed { .. }
    ));
    let mut execute = args;
    execute["confirm"] = preview["execute_confirmation"]["confirm"].clone();
    assert!(execute["confirm"].is_string());
    *state.impact_count.lock().unwrap() = Some(732);
    let drift = dispatcher.dispatch("oracle_execute", execute).unwrap_err();
    assert_eq!(drift.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(drift.statement_outcome, Some(StatementOutcome::NotStarted));
    assert!(executed_statements(&state).is_empty());
}

#[test]
fn merge_target_binds_its_mutation_closure_and_refuses_an_unreadable_catalog() {
    let state = Arc::new(ExecState::default());
    let dispatcher = masked_count_preview(&state);
    let args = json!({
        "sql": "MERGE INTO APP.T t USING (SELECT 1 AS ID FROM DUAL) s ON (t.ID=s.ID) WHEN MATCHED THEN UPDATE SET t.C=s.ID WHEN NOT MATCHED THEN INSERT (ID,C) VALUES (s.ID,s.ID)",
        "commit": true,
    });
    let preview = dispatcher
        .dispatch("oracle_preview_sql", args.clone())
        .unwrap();
    assert!(
        preview
            .pointer("/execute_confirmation/confirm")
            .is_some_and(Value::is_string)
    );
    let decisive = &preview["impact"]["binding"]["decisive"];
    let objects = decisive["objects"]["value"].as_array().unwrap();
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0]["identity"]["status"], "computed");
    let identity: Value =
        serde_json::from_str(objects[0]["identity"]["value"].as_str().unwrap()).unwrap();
    assert_eq!(identity, json!(["APP", "T", "TABLE", 42]));
    assert_eq!(
        decisive["action_fields"]["mutation_effect_closure"]["status"],
        "computed"
    );
    assert!(decisive["action_fields"].get("rows").is_none());
    state
        .mutation_catalog_unreadable
        .store(true, Ordering::SeqCst);
    let error = dispatcher.dispatch("oracle_preview_sql", args).unwrap_err();
    assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
    assert_eq!(
        error.impact_decisive.unwrap().field,
        "mutation_effect_closure"
    );
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    assert!(executed_statements(&state).is_empty());
}

#[cfg(feature = "plsql-intelligence")]
#[test]
fn mutation_previews_bind_native_table_scalars_and_reject_unproven_expressions() {
    const OSON: &str = r#"OSON("J_VAL" FORMAT OSON , 'ime' RETURNING RAW(2000) NULL ON ERROR)"#;
    let column = |name, ty, virtual_, hidden, generated, expr: Option<&str>| {
        let length = expr.map_or(0, str::len).to_string();
        semantic_row(&[
            ("OWNER", Some("APP")),
            ("TABLE_NAME", Some("T")),
            ("COLUMN_NAME", Some(name)),
            ("DATA_TYPE", Some(ty)),
            ("DATA_TYPE_OWNER", None),
            ("VIRTUAL_COLUMN", Some(virtual_)),
            ("HIDDEN_COLUMN", Some(hidden)),
            ("USER_GENERATED", Some(generated)),
            ("DATA_DEFAULT", expr),
            ("DEFAULT_LENGTH", Some(&length)),
        ])
    };
    let state = Arc::new(ExecState::default());
    *state.impact_count.lock().unwrap() = Some(1);
    let dispatcher = masked_count_preview(&state);
    let catalog = |virtual_sql, hidden, generated, default_sql| {
        let rows = vec![
            column("ID", "NUMBER", "NO", "NO", "YES", None),
            column("C", "NUMBER", "NO", "NO", "YES", None),
            column("J_VAL", "JSON", "NO", "NO", "YES", None),
            column(
                "VIRTUAL_VAL",
                "NUMBER",
                "YES",
                "NO",
                "YES",
                Some(virtual_sql),
            ),
            column(
                "SYS_IME_OSON_AABBCCDDEEFF00112233445566778899",
                "RAW",
                "YES",
                hidden,
                generated,
                Some(OSON),
            ),
            column(
                "CREATED_AT",
                "TIMESTAMP(6)",
                "NO",
                "NO",
                "YES",
                Some(default_sql),
            ),
        ];
        let mut reads = state.impact_catalog_reads.lock().unwrap();
        reads.insert(CatalogQueryId::MutationColumns.spec().sql, Ok(rows));
        reads.insert(CatalogQueryId::ClosureDependencies.spec().sql, Ok(vec![]));
    };
    let insert = "INSERT INTO APP.T (ID,C) VALUES (2,1)";
    catalog(r#""C"+1"#, "YES", "NO", "SYSTIMESTAMP");
    for sql in [
        insert,
        "UPDATE APP.T SET C=2 WHERE ID=1",
        "DELETE FROM APP.T WHERE ID=1",
    ] {
        let preview = dispatcher
            .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
            .unwrap();
        assert!(
            preview
                .pointer("/execute_confirmation/confirm")
                .is_some_and(Value::is_string)
        );
        assert_eq!(
            preview
                .pointer("/impact/binding/decisive/action_fields/mutation_effect_closure/status"),
            Some(&json!("computed"))
        );
    }
    for (virtual_sql, hidden, generated, default_sql) in [
        ("APP.UNPROVEN(C)", "YES", "NO", "SYSTIMESTAMP"),
        (r#""C"+1"#, "YES", "NO", "APP.UNPROVEN()"),
        (r#""C"+1"#, "NO", "NO", "SYSTIMESTAMP"),
        (r#""C"+1"#, "YES", "YES", "SYSTIMESTAMP"),
    ] {
        catalog(virtual_sql, hidden, generated, default_sql);
        let error = dispatcher
            .dispatch("oracle_preview_sql", json!({"sql":insert,"commit":true}))
            .unwrap_err();
        assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
        assert_eq!(
            error.impact_decisive.unwrap().field,
            "mutation_effect_closure"
        );
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    }
    assert!(executed_statements(&state).is_empty());
}

#[test]
fn impact_count_probe_refuses_nonnumeric_number_with_distinct_reason() {
    let state = Arc::new(ExecState::default());
    *state.impact_count_text.lock().unwrap() = Some("invalid".into());
    let dispatcher = masked_count_preview(&state);
    let error = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({"sql":"UPDATE APP.T SET C=1 WHERE ID=1","commit":true}),
        )
        .unwrap_err();
    assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    let detail = error.impact_decisive.unwrap();
    assert_eq!(detail.field, "rows");
    assert_eq!(detail.reason, "probe_value_unparseable");
    assert!(executed_statements(&state).is_empty());
}

#[test]
fn impact_rows_unknown_mutation_catalog_is_unavailable_never_zero() {
    let state = Arc::new(ExecState::default());
    state
        .mutation_catalog_unreadable
        .store(true, Ordering::SeqCst);
    *state.impact_count.lock().unwrap() = Some(0); // readable zero is distinct from unknown metadata
    let dispatcher = OracleDispatcher::new(Box::new(ExecRecordingMock::new(Arc::clone(&state))));
    let result = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({"sql":"UPDATE APP.T SET C=1 WHERE ID=1"}),
        )
        .unwrap();
    assert_eq!(result["impact"]["rows"]["status"], "unavailable");
    assert!(result["impact"]["rows"].get("value").is_none());
    assert!(executed_statements(&state).is_empty());
}

#[test]
fn impact_rows_preserve_flashback_refusals_without_zero_or_preview_abort() {
    for (message, reason) in [
        (
            Some("ORA-01466: unable to read data - table definition has changed"),
            Some("flashback_definition_changed"),
        ),
        (
            Some("ORA-08180: no snapshot found based on specified time"),
            Some("flashback_retention_exceeded"),
        ),
        (
            Some("ORA-02070: database REMOTE does not support flashback in this context"),
            Some("flashback_not_flashbackable"),
        ),
        (None, None),
    ] {
        let state = Arc::new(ExecState::default());
        *state.impact_count.lock().unwrap() = Some(0);
        *state.impact_read_error.lock().unwrap() =
            message.map(|message| DbError::Query(message.into()));
        let dispatcher =
            OracleDispatcher::new(Box::new(ExecRecordingMock::new(Arc::clone(&state))));
        let preview = dispatcher
            .dispatch(
                "oracle_preview_sql",
                json!({"sql":"UPDATE APP.T SET C=1 WHERE ID=1"}),
            )
            .expect("read refusal must not abort the preview");
        assert_eq!(preview["required_level"], "READ_WRITE");
        let rows = &preview["impact"]["rows"];
        if let Some(reason) = reason {
            assert_eq!(
                rows,
                &json!({"status":"unavailable","reason":reason}),
                "{message:?}"
            );
            assert!(rows.get("value").is_none(), "unknown must not become zero");
        } else {
            assert_eq!(rows["status"], "estimated");
            assert_eq!(
                rows["value"]["value"], 0,
                "a successful zero remains a real estimate"
            );
        }
        assert!(
            executed_statements(&state)
                .iter()
                .all(|sql| !sql.to_ascii_uppercase().contains("UPDATE APP.T")),
            "preview never executes candidate DML"
        );
    }
}

#[test]
fn impact_rows_preserve_scn_probe_refusals_before_and_after_count() {
    for after_count in [false, true] {
        let state = Arc::new(ExecState::default());
        *state.impact_count.lock().unwrap() = Some(0);
        *state.impact_scn_error.lock().unwrap() = Some((
            after_count,
            DbError::Query("ORA-01031: insufficient privileges".into()),
        ));
        let dispatcher =
            OracleDispatcher::new(Box::new(ExecRecordingMock::new(Arc::clone(&state))));
        let preview = dispatcher
            .dispatch(
                "oracle_preview_sql",
                json!({"sql":"UPDATE APP.T SET C=1 WHERE ID=1"}),
            )
            .expect("SCN refusal must not abort the preview");
        assert_eq!(
            preview["impact"]["rows"],
            json!({"status":"unavailable","reason":"no_privilege"}),
            "after_count={after_count}"
        );
        let count_reads = state
            .queried
            .lock()
            .unwrap()
            .iter()
            .filter(|sql| {
                sql.contains("impact_probe") && sql.to_ascii_uppercase().contains("SELECT COUNT(*)")
            })
            .count();
        assert_eq!(count_reads, usize::from(after_count));
        assert!(
            executed_statements(&state)
                .iter()
                .all(|sql| !sql.to_ascii_uppercase().contains("UPDATE APP.T"))
        );
    }
}

#[test]
fn anonymous_approval_binds_by_statement_digest_with_no_object_identity() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    let sql = "BEGIN SYS.DBMS_OUTPUT.PUT_LINE('first'); END;";
    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
        .unwrap();
    assert_eq!(
        preview["impact"]["binding"]["decisive"]["objects"],
        json!({"status":"not_applicable","reason":"no_object"})
    );
    assert!(preview["execute_confirmation"]["confirm"].is_string());
    let applied = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":sql,"commit":true,
        "confirm":preview["execute_confirmation"]["confirm"]}),
        )
        .unwrap();
    assert_eq!(applied["committed"], true);
    assert!(
        executed_statements(&state)
            .iter()
            .any(|statement| statement.contains(sql))
    );
}

fn absent_create_dispatcher() -> (Arc<ExecState>, OracleDispatcher) {
    let state = Arc::new(ExecState::default());
    *state.conditional_ddl_server_version.lock().unwrap() = Some("23.0.0.0.0".into());
    for id in [
        CatalogQueryId::ClosureMemberObject,
        CatalogQueryId::CreateTargetUserObject,
    ] {
        state
            .impact_catalog_reads
            .lock()
            .unwrap()
            .insert(id.spec().sql, Ok(vec![]));
    }
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".into()),
        ddl_level(),
    );
    (state, dispatcher)
}

const ABSENT_QUOTED_VIEW: &str = "CREATE OR REPLACE VIEW APP.\"New_V\" AS SELECT 1 N FROM SYS.DUAL";
const ABSENT_VIEW: &str = "CREATE OR REPLACE VIEW APP.NEW_V AS SELECT 1 N FROM SYS.DUAL";
const ABSENT_OTHER_VIEW: &str = "CREATE OR REPLACE VIEW OTHER.NEW_V AS SELECT 1 N FROM SYS.DUAL";

#[cfg(not(feature = "plsql-intelligence"))]
#[test]
fn create_absent_view_requires_compile_proof_before_confirmation() {
    for sql in [ABSENT_QUOTED_VIEW, ABSENT_VIEW, ABSENT_OTHER_VIEW] {
        let (state, dispatcher) = absent_create_dispatcher();
        let error = dispatcher
            .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
            .expect_err("a view's static SELECT needs compile-time callback proof");
        assert_eq!(error.error_class, ErrorClass::ForbiddenStatement);
        assert_engine_free_compile_error(&error);
        let response = serde_json::to_value(error).unwrap();
        assert!(response.get("execute_confirmation").is_none());
        assert!(executed_statements(&state).is_empty());
        assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn ddl_absent_target_mints_and_applies_with_bound_identity() {
    for (sql, owner, name, kind, authority) in [
        (
            "CREATE TABLE new_t (N NUMBER)",
            "APP",
            "NEW_T",
            "TABLE",
            CatalogQueryId::CreateTargetUserObject,
        ),
        #[cfg(feature = "plsql-intelligence")]
        (
            ABSENT_QUOTED_VIEW,
            "APP",
            "New_V",
            "VIEW",
            CatalogQueryId::CreateTargetUserObject,
        ),
        (
            "CREATE TABLE OTHER.NEW_T (N NUMBER)",
            "OTHER",
            "NEW_T",
            "TABLE",
            CatalogQueryId::CreateTargetDbaObject,
        ),
        (
            "DROP TABLE IF EXISTS new_t",
            "APP",
            "NEW_T",
            "TABLE",
            CatalogQueryId::CreateTargetUserObject,
        ),
        (
            "DROP TABLE IF EXISTS OTHER.\"New_T\"",
            "OTHER",
            "New_T",
            "TABLE",
            CatalogQueryId::CreateTargetDbaObject,
        ),
    ] {
        let (state, dispatcher) = absent_create_dispatcher();
        let preview = dispatcher
            .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
            .unwrap();
        let objects = preview["impact"]["binding"]["decisive"]["objects"]["value"]
            .as_array()
            .unwrap();
        assert_eq!(objects.len(), 1);
        let target = &objects[0];
        let identity: Value =
            serde_json::from_str(target["identity"]["value"].as_str().unwrap()).unwrap();
        assert_eq!(
            identity,
            json!({"owner":owner,"name":name,"object_type":kind,"absent":true})
        );
        assert_eq!(target["identity"]["status"], "computed");
        assert_eq!(
            target["status"],
            json!({"status":"computed","value":"ABSENT"})
        );
        assert_eq!(
            target["source_hash"],
            json!({"status":"not_applicable","reason":"no_source"})
        );
        let root = oraclemcp_db::DependentObject {
            owner: owner.into(),
            name: name.into(),
            object_type: kind.into(),
        };
        assert_eq!(
            target["dependency_hash"]["value"],
            json!(impact_grants::digest_json(&(root, Vec::<OracleRow>::new())))
        );
        let reads_before = state
            .queried
            .lock()
            .unwrap()
            .iter()
            .filter(|q| *q == authority.spec().sql)
            .count();
        assert!(reads_before > 0);
        let token = preview["execute_confirmation"]["confirm"].as_str().unwrap();
        let applied = dispatcher
            .dispatch(
                "oracle_execute",
                json!({"sql":sql,"commit":true,"confirm":token}),
            )
            .unwrap();
        assert_eq!(applied["committed"], true);
        assert!(
            state
                .queried
                .lock()
                .unwrap()
                .iter()
                .filter(|q| *q == authority.spec().sql)
                .count()
                > reads_before
        );
        assert_eq!(
            executed_statements(&state)
                .iter()
                .filter(|sent| sent.contains(sql))
                .count(),
            1
        );
        assert_eq!(state.commits.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn conditional_ddl_create_binds_exact_identity_and_executes_original_sql() {
    let sql = "CREATE TABLE IF /* condition */ NOT EXISTS other.\"Inventory\" (N NUMBER)";
    let (state, dispatcher) = absent_create_dispatcher();
    *state.conditional_ddl_server_version.lock().unwrap() = Some("23.26.2.0.0".into());
    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
        .unwrap();
    let objects = preview["impact"]["binding"]["decisive"]["objects"]["value"]
        .as_array()
        .unwrap();
    assert_eq!(objects.len(), 1);
    let identity: Value =
        serde_json::from_str(objects[0]["identity"]["value"].as_str().unwrap()).unwrap();
    assert_eq!(
        identity,
        json!({"owner":"OTHER","name":"Inventory","object_type":"TABLE","absent":true})
    );
    assert!(executed_statements(&state).is_empty());
    let token = preview["execute_confirmation"]["confirm"].as_str().unwrap();
    let applied = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":sql,"commit":true,"confirm":token}),
        )
        .unwrap();
    assert_eq!(applied["committed"], true);
    assert_eq!(
        executed_statements(&state)
            .iter()
            .filter(|sent| sent.contains(sql))
            .count(),
        1
    );
    let reads = state.queried.lock().unwrap();
    assert!(
        reads
            .iter()
            .any(|q| q == CatalogQueryId::CreateTargetDbaObject.spec().sql)
    );
    assert!(
        !reads
            .iter()
            .any(|q| q == CatalogQueryId::CreateTargetUserObject.spec().sql)
    );
}

#[test]
fn conditional_ddl_named_indexes_bind_the_index_on_preview_and_apply() {
    for head in ["INDEX", "UNIQUE INDEX", "BITMAP INDEX"] {
        for modifier in ["", "IF NOT EXISTS "] {
            let sql = format!("CREATE {head} {modifier}\"MiX\".\"I.x\" ON OTHER.T (N)");
            let (state, dispatcher) = absent_create_dispatcher();
            *state.conditional_ddl_server_version.lock().unwrap() = Some("23.4.0.0.0".into());
            let preview = dispatcher
                .dispatch("oracle_preview_sql", json!({"sql": sql, "commit": true}))
                .unwrap_or_else(|err| panic!("{sql}: {err:?}"));
            let objects = preview["impact"]["binding"]["decisive"]["objects"]["value"]
                .as_array()
                .unwrap();
            assert_eq!(objects.len(), 1, "{sql}");
            let identity: Value =
                serde_json::from_str(objects[0]["identity"]["value"].as_str().unwrap()).unwrap();
            assert_eq!(
                identity,
                json!({"owner":"MiX","name":"I.x","object_type":"INDEX","absent":true}),
                "{sql}"
            );
            assert!(executed_statements(&state).is_empty());
            let token = preview["execute_confirmation"]["confirm"].as_str().unwrap();
            dispatcher
                .dispatch(
                    "oracle_execute",
                    json!({"sql": sql, "commit": true, "confirm": token}),
                )
                .unwrap();
            assert_eq!(
                executed_statements(&state)
                    .iter()
                    .filter(|sent| sent.contains(&sql))
                    .count(),
                1,
                "{sql}"
            );
        }
    }
}

#[test]
fn conditional_ddl_quoted_multibyte_index_preserves_dictionary_binds() {
    for (owner, name) in [("Elsewhere", "Café"), ("Équipe", "Cafe\u{301}")] {
        let sql =
            format!(r#"CREATE UNIQUE INDEX IF NOT EXISTS "{owner}"."{name}" ON "{owner}"."T" (N)"#);
        let (state, dispatcher) = absent_create_dispatcher();
        *state.conditional_ddl_server_version.lock().unwrap() = Some("23.4.0.0.0".into());
        let check_dictionary_binds = || {
            let reads = std::mem::take(&mut *state.create_target_dba_binds.lock().unwrap());
            assert!(!reads.is_empty(), "expected an authoritative index lookup");
            for binds in reads {
                assert_eq!(
                    binds,
                    [
                        OracleBind::from(owner),
                        OracleBind::from(name),
                        OracleBind::from("INDEX")
                    ]
                );
            }
        };
        let preview = dispatcher
            .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
            .unwrap();
        check_dictionary_binds();
        let objects = preview["impact"]["binding"]["decisive"]["objects"]["value"]
            .as_array()
            .unwrap();
        assert_eq!(objects.len(), 1);
        let identity: Value =
            serde_json::from_str(objects[0]["identity"]["value"].as_str().unwrap()).unwrap();
        assert_eq!(
            identity,
            json!({"owner":owner,"name":name,"object_type":"INDEX","absent":true})
        );
        assert!(executed_statements(&state).is_empty());
        let token = preview["execute_confirmation"]["confirm"].as_str().unwrap();
        dispatcher
            .dispatch(
                "oracle_execute",
                json!({"sql":sql,"commit":true,"confirm":token}),
            )
            .unwrap();
        check_dictionary_binds();
        assert_eq!(
            executed_statements(&state)
                .iter()
                .filter(|sent| sent.ends_with(&sql))
                .count(),
            1
        );
    }
}

#[test]
fn conditional_ddl_drop_schema_families_bind_dictionary_types() {
    let rows = [
        ("TABLE", "TABLE"),
        ("VIEW", "VIEW"),
        ("INDEX", "INDEX"),
        ("SEQUENCE", "SEQUENCE"),
        ("SYNONYM", "SYNONYM"),
        ("MATERIALIZED VIEW", "MATERIALIZED VIEW"),
        ("ANALYTIC VIEW", "ANALYTIC VIEW"),
        ("ATTRIBUTE DIMENSION", "ATTRIBUTE DIMENSION"),
        ("PROPERTY GRAPH", "PROPERTY GRAPH"),
        ("MATERIALIZED ZONEMAP", "MATERIALIZED ZONEMAP"),
        ("MLE ENV", "MLE ENVIRONMENT"),
        ("CLUSTER", "CLUSTER"),
        ("DOMAIN", "DOMAIN"),
        ("HIERARCHY", "HIERARCHY"),
        ("TRIGGER", "TRIGGER"),
        ("FUNCTION", "FUNCTION"),
        ("PROCEDURE", "PROCEDURE"),
        ("PACKAGE", "PACKAGE"),
        ("PACKAGE BODY", "PACKAGE BODY"),
        ("TYPE", "TYPE"),
        ("TYPE BODY", "TYPE BODY"),
        ("MLE MODULE", "MLE MODULE"),
        ("LIBRARY", "LIBRARY"),
        ("ASSEMBLY", "ASSEMBLY"),
        ("INDEXTYPE", "INDEXTYPE"),
        ("OPERATOR", "OPERATOR"),
    ];
    for (head, dictionary_type) in rows {
        let name = if head == "PACKAGE BODY" {
            "EMP_API"
        } else {
            "E"
        };
        let sql = format!("DROP {head} IF EXISTS OTHER.{name}");
        let state = Arc::new(ExecState::default());
        *state.conditional_ddl_server_version.lock().unwrap() = Some("23.4.0.0.0".into());
        if head == "TRIGGER" {
            state.impact_catalog_reads.lock().unwrap().insert(
                CatalogQueryId::GetSource.spec().sql,
                Ok(vec![semantic_row(&[
                    ("LINE", Some("1")),
                    (
                        "TEXT",
                        Some("TRIGGER E BEFORE INSERT ON OTHER.T BEGIN NULL; END;"),
                    ),
                ])]),
            );
        }
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".into()),
            admin_level(),
        );
        assert_eq!(
            impact::dependency_target_prefix(&sql),
            Some((Some("OTHER".into()), name.into(), dictionary_type.into())),
            "{sql}"
        );
        let result = dispatcher.dispatch("oracle_preview_sql", json!({"sql":sql, "commit":true}));
        let external = matches!(
            head,
            "MLE MODULE" | "LIBRARY" | "ASSEMBLY" | "INDEXTYPE" | "OPERATOR"
        );
        if external || (impact::is_plsql_unit_type(head) && !cfg!(feature = "plsql-intelligence")) {
            let err = result.expect_err("the fixture cannot prove these source effects");
            let detail = err
                .impact_decisive
                .as_ref()
                .unwrap_or_else(|| panic!("{sql}: {err:?}"));
            assert_eq!(
                err.error_class,
                ErrorClass::ImpactDecisiveUnavailable,
                "{sql}"
            );
            assert_eq!(detail.field, "source_effects", "{sql}");
            if external {
                assert_eq!(detail.reason, "engine_not_wired", "{sql}");
            }
            assert!(executed_statements(&state).is_empty());
            continue;
        }
        let preview = result.unwrap_or_else(|err| panic!("{sql}: {err:?}"));
        let objects = preview["impact"]["binding"]["decisive"]["objects"]["value"]
            .as_array()
            .unwrap();
        assert_eq!(objects.len(), 1, "{sql}");
        let identity: Value =
            serde_json::from_str(objects[0]["identity"]["value"].as_str().unwrap()).unwrap();
        assert_eq!(
            identity,
            json!(["OTHER", name, dictionary_type, 42]),
            "{sql}"
        );
        let token = preview["execute_confirmation"]["confirm"].as_str().unwrap();
        assert!(executed_statements(&state).is_empty());
        dispatcher
            .dispatch(
                "oracle_execute",
                json!({"sql":sql,"commit":true,"confirm":token}),
            )
            .unwrap_or_else(|err| panic!("{sql}: {err:?}"));
        assert_eq!(
            executed_statements(&state)
                .iter()
                .filter(|sent| sent.contains(&sql))
                .count(),
            1,
            "{sql}"
        );
    }
}

#[test]
fn conditional_ddl_global_and_non_object_names_refuse_before_submission() {
    for head in [
        "USER",
        "TABLESPACE",
        "DIRECTORY",
        "PUBLIC SYNONYM",
        "PUBLIC DATABASE LINK",
        "DATABASE LINK",
        "INMEMORY JOIN GROUP",
    ] {
        let sql = format!("DROP {head} IF EXISTS E");
        let state = Arc::new(ExecState::default());
        *state.conditional_ddl_server_version.lock().unwrap() = Some("23.4.0.0.0".into());
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(ExecRecordingMock::new(Arc::clone(&state))),
            Some("dev".into()),
            admin_level(),
        );
        let error = dispatcher
            .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
            .expect_err("schema object lookup cannot prove this target");
        assert_eq!(
            error.error_class,
            ErrorClass::ImpactDecisiveUnavailable,
            "{sql}"
        );
        let detail = error.impact_decisive.unwrap();
        assert_eq!(
            (detail.field.as_str(), detail.reason.as_str()),
            ("object_identities", "catalog_unavailable"),
            "{sql}"
        );
        assert!(executed_statements(&state).is_empty());
        assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn conditional_ddl_view_preserves_compile_proof_and_named_identity() {
    for sql in [
        "CREATE VIEW IF NOT EXISTS OTHER.NEW_V AS SELECT 1 N FROM SYS.DUAL",
        "CREATE EDITIONING VIEW IF NOT EXISTS OTHER.NEW_V AS SELECT N FROM OTHER.T",
    ] {
        let (state, dispatcher) = absent_create_dispatcher();
        *state.conditional_ddl_server_version.lock().unwrap() = Some("23.4.0.0.0".into());
        let result = dispatcher.dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}));
        #[cfg(feature = "plsql-intelligence")]
        {
            let preview = result.unwrap();
            let decisive = &preview["impact"]["binding"]["decisive"];
            assert_eq!(
                decisive["compile_parse_closure_digest"]["status"],
                "computed"
            );
            let identity: Value = serde_json::from_str(
                decisive["objects"]["value"][0]["identity"]["value"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                identity,
                json!({"owner":"OTHER","name":"NEW_V","object_type":"VIEW","absent":true})
            );
            assert!(preview["execute_confirmation"]["confirm"].is_string());
        }
        #[cfg(not(feature = "plsql-intelligence"))]
        assert_engine_free_compile_error(
            &result.expect_err("the static SELECT requires compile proof"),
        );
        assert!(executed_statements(&state).is_empty());
    }
}

#[test]
fn conditional_ddl_drop_binds_and_rechecks_the_named_existing_table() {
    let sql = "DROP TABLE IF EXISTS other.\"Inventory\"";
    let state = Arc::new(ExecState::default());
    let dispatcher = OracleDispatcher::new_with_profile_level(
        Box::new(ExecRecordingMock::new(Arc::clone(&state))),
        Some("dev".into()),
        ddl_level(),
    );
    *state.conditional_ddl_server_version.lock().unwrap() = Some("23.0.0.0.0".into());
    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
        .unwrap();
    let objects = preview["impact"]["binding"]["decisive"]["objects"]["value"]
        .as_array()
        .unwrap();
    assert_eq!(objects.len(), 1);
    let identity: Value =
        serde_json::from_str(objects[0]["identity"]["value"].as_str().unwrap()).unwrap();
    assert_eq!(identity[0], "OTHER");
    assert_eq!(identity[1], "Inventory");
    assert_eq!(identity[2], "TABLE");
    assert!(identity[3].as_u64().unwrap() > 0);
    let token = preview["execute_confirmation"]["confirm"].as_str().unwrap();
    assert!(executed_statements(&state).is_empty());
    let applied = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":sql,"commit":true,"confirm":token}),
        )
        .unwrap();
    assert_eq!(applied["committed"], true);
    assert_eq!(
        executed_statements(&state)
            .iter()
            .filter(|sent| sent.contains(sql))
            .count(),
        1
    );
}

#[test]
fn conditional_ddl_requires_supported_server_on_preview_and_apply() {
    let sql = "CREATE TABLE IF NOT EXISTS other.inventory (N NUMBER)";
    for version in [
        None,
        Some("19.24.0.0.0"),
        Some("21.3.0.0.0"),
        Some("unknown"),
        Some("23oops"),
    ] {
        let (state, dispatcher) = absent_create_dispatcher();
        *state.conditional_ddl_server_version.lock().unwrap() = version.map(str::to_owned);
        let err = dispatcher
            .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
            .expect_err("unproven server version");
        assert_eq!(err.error_class, ErrorClass::RuntimeStateRequired);
        assert!(
            serde_json::to_value(err)
                .unwrap()
                .to_string()
                .contains("conditional_ddl_requires_23ai")
        );
        assert!(executed_statements(&state).is_empty());
        assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    }
    let (state, dispatcher) = absent_create_dispatcher();
    *state.conditional_ddl_server_version.lock().unwrap() = Some("Oracle Database 23ai".into());
    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
        .unwrap();
    let token = preview["execute_confirmation"]["confirm"].as_str().unwrap();
    *state.conditional_ddl_server_version.lock().unwrap() = Some("21.3.0".into());
    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":sql,"commit":true,"confirm":token}),
        )
        .expect_err("recheck the server on apply");
    assert_eq!(
        error.statement_outcome,
        Some(oraclemcp_error::StatementOutcome::NotStarted)
    );
    assert!(executed_statements(&state).is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

#[test]
fn ddl_absent_target_does_not_authorize_an_unconditional_drop() {
    let (state, dispatcher) = absent_create_dispatcher();
    let error = dispatcher
        .dispatch(
            "oracle_preview_sql",
            json!({"sql":"DROP TABLE APP.NEW_T", "commit":true}),
        )
        .expect_err("ordinary DROP requires an existing target");
    assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
    assert_eq!(error.impact_decisive.unwrap().field, "object_identities");
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    assert!(executed_statements(&state).is_empty());
    assert_eq!(state.commits.load(Ordering::SeqCst), 0);
}

#[test]
fn ddl_absent_target_appearing_before_apply_requires_repreview() {
    let assert_repreview = |sql: &str| {
        let (state, dispatcher) = absent_create_dispatcher();
        let preview = dispatcher
            .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
            .unwrap();
        // The usual catalog fixture now returns an existing object with an Oracle ID.
        state.impact_catalog_reads.lock().unwrap().clear();
        let error = dispatcher
            .dispatch(
                "oracle_execute",
                json!({"sql":sql,"commit":true,
            "confirm":preview["execute_confirmation"]["confirm"]}),
            )
            .unwrap_err();
        assert_eq!(
            error.error_class,
            ErrorClass::RepreviewRequired,
            "{error:?}"
        );
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        assert!(
            !executed_statements(&state)
                .iter()
                .any(|sent| sent.contains(sql))
        );
        assert_eq!(state.commits.load(Ordering::SeqCst), 0);
    };
    assert_repreview("CREATE TABLE APP.NEW_T (N NUMBER)");
    assert_repreview("DROP TABLE IF EXISTS APP.NEW_T");
    assert_repreview("DROP TABLE IF EXISTS OTHER.NEW_T");
    #[cfg(feature = "plsql-intelligence")]
    assert_repreview(ABSENT_VIEW);
}

#[test]
fn ddl_absent_target_requires_unambiguous_authoritative_lookup() {
    for (sql, catalog) in [
        (
            "CREATE TABLE OTHER.NEW_T (N NUMBER)",
            CatalogQueryId::ClosureMemberObject,
        ),
        (
            "CREATE TABLE APP.NEW_T (N NUMBER)",
            CatalogQueryId::CreateTargetUserObject,
        ),
        #[cfg(feature = "plsql-intelligence")]
        (ABSENT_OTHER_VIEW, CatalogQueryId::CreateTargetDbaObject),
        (
            "DROP TABLE IF EXISTS APP.NEW_T",
            CatalogQueryId::CreateTargetUserObject,
        ),
        (
            "DROP TABLE IF EXISTS OTHER.NEW_T",
            CatalogQueryId::ClosureMemberObject,
        ),
        (
            "DROP TABLE IF EXISTS OTHER.NEW_T",
            CatalogQueryId::CreateTargetDbaObject,
        ),
        (
            "CREATE TABLE NEW_T (N NUMBER)",
            CatalogQueryId::CreateTargetDbaObject,
        ),
    ] {
        for result in [
            Err(DbError::ServerQuery(
                "ORA-01031: fixture lookup denied".into(),
            )),
            Ok(vec![OracleRow::default(); 2]),
        ] {
            let (state, dispatcher) = absent_create_dispatcher();
            // An unqualified target in another CURRENT_SCHEMA still needs DBA
            // evidence. USER_OBJECTS continues to describe the login's schema.
            if sql == "CREATE TABLE NEW_T (N NUMBER)" {
                state.impact_schema_epoch.store(1, Ordering::SeqCst);
            }
            state
                .impact_catalog_reads
                .lock()
                .unwrap()
                .insert(catalog.spec().sql, result);
            let error = dispatcher
                .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
                .unwrap_err();
            assert_eq!(
                error.error_class,
                ErrorClass::ImpactDecisiveUnavailable,
                "{error:?}"
            );
            assert_eq!(error.impact_decisive.unwrap().field, "object_identities");
            assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
            assert!(
                !executed_statements(&state)
                    .iter()
                    .any(|sent| sent.contains(sql))
            );
            assert_eq!(state.commits.load(Ordering::SeqCst), 0);
        }
    }
}

#[test]
fn create_absent_target_names_unreadable_trigger_catalog_only_when_the_read_failed() {
    let sql = "CREATE TABLE NEW_T (N NUMBER)";
    for (result, unreadable) in [
        (
            Err(DbError::ServerQuery(
                "ORA-00942: fixture trigger catalog unavailable".into(),
            )),
            true,
        ),
        (Ok(vec![OracleRow::default()]), false),
    ] {
        let (state, dispatcher) = absent_create_dispatcher();
        state
            .impact_catalog_reads
            .lock()
            .unwrap()
            .insert(CatalogQueryId::DdlTriggers.spec().sql, result);
        let error = dispatcher
            .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
            .unwrap_err();
        let detail = error.impact_decisive.unwrap();
        assert_eq!(error.error_class, ErrorClass::ImpactDecisiveUnavailable);
        assert_eq!(detail.field, "ddl_effect_closure");
        assert_eq!(detail.reason, "catalog_unavailable");
        assert_eq!(error.message.contains("SYS.DBA_TRIGGERS"), unreadable);
        assert_eq!(
            error
                .next_steps
                .iter()
                .any(|step| step.contains("SELECT ANY DICTIONARY")),
            unreadable
        );
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        assert!(
            executed_statements(&state)
                .iter()
                .all(|sent| !sent.contains(sql))
        );
    }
}

#[test]
fn anonymous_statement_drift_requires_repreview_before_execution() {
    let state = Arc::new(ExecState::default());
    let dispatcher = workspace_dispatcher(&state);
    let sql = "BEGIN SYS.DBMS_OUTPUT.PUT_LINE('first'); END;";
    let preview = dispatcher
        .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
        .unwrap();
    let before = executed_statements(&state);
    let error = dispatcher
        .dispatch(
            "oracle_execute",
            json!({"sql":"BEGIN SYS.DBMS_OUTPUT.PUT_LINE('different'); END;",
        "commit":true,"confirm":preview["execute_confirmation"]["confirm"]}),
        )
        .unwrap_err();
    assert_eq!(error.error_class, ErrorClass::RepreviewRequired);
    assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
    assert_eq!(executed_statements(&state), before);
}

mod preview_policy {
    use super::*;

    struct PreviewConnection {
        calls: Arc<AtomicUsize>,
        deny_locks: bool,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for PreviewConnection {
        fn backend(&self) -> OracleBackend {
            self.calls.fetch_add(1, Ordering::SeqCst);
            OracleBackend::RustOracle
        }
        async fn close(&self, _: &Cx) -> Result<(), DbError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn ping(&self, _: &Cx) -> Result<(), DbError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        async fn describe(&self, cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            SourceLookupMock.describe(cx).await
        }
        async fn query_rows(
            &self,
            cx: &Cx,
            sql: &str,
            binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.deny_locks
                && [
                    CatalogQueryId::ImpactDbaDdlLocksForObject,
                    CatalogQueryId::ImpactVAccessForObject,
                ]
                .iter()
                .any(|id| sql == id.spec().sql)
            {
                return Err(DbError::ServerQuery(
                    "ORA-01031: synthetic lock visibility denied".into(),
                ));
            }
            SourceLookupMock.query_rows(cx, sql, binds).await
        }
        async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            panic!("preview candidate executed")
        }
        async fn commit(&self, _: &Cx) -> Result<(), DbError> {
            panic!("preview committed")
        }
        async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn configured(
        strict: bool,
        rate: u32,
        level: SessionLevelState,
        deny_locks: bool,
    ) -> (OracleDispatcher, Arc<AtomicUsize>) {
        let config = OracleMcpConfig::from_toml_str(&format!(
            "[[profiles]]\nname='preview'\nconnect_string='synthetic/service'\nmax_level='ADMIN'\nrequire_impact={strict}\npreview_rate_per_minute={rate}\n"
        )).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let dispatcher = OracleDispatcher::new_with_profile_level(
            Box::new(PreviewConnection {
                calls: Arc::clone(&calls),
                deny_locks,
            }),
            Some("preview".into()),
            level,
        )
        .with_profile_drain_state(ProfileDrainState::from_config(config));
        (dispatcher, calls)
    }

    fn preview_level(
        dispatcher: &OracleDispatcher,
        lane: &str,
        generation: u64,
    ) -> Result<Value, ErrorEnvelope> {
        dispatcher.dispatch_with_context(
            "oracle_set_session_level",
            json!({"level":"READ_WRITE","ttl_seconds":60}),
            DispatchContext::default().with_lane_identity(lane, generation),
        )
    }

    #[test]
    fn preview_rate_limit_per_lane_holds_no_io() {
        let (dispatcher, calls) = configured(
            false,
            30,
            SessionLevelState::new(OperatingLevel::Admin, false),
            false,
        );
        for _ in 0..30 {
            let response = preview_level(&dispatcher, "one", 1).unwrap();
            assert!(response["confirmation"]["confirm"].is_string());
        }
        let before = calls.load(Ordering::SeqCst);
        let error = preview_level(&dispatcher, "one", 1).unwrap_err();
        assert_eq!(error.error_class, ErrorClass::RateLimited);
        assert!(
            error
                .retry_after_ms
                .is_some_and(|value| value > 0 && value <= 2000)
        );
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        assert_eq!(calls.load(Ordering::SeqCst), before);
    }

    #[test]
    fn preview_rate_limit_change_request_open_before_catalog_reads() {
        let (dispatcher, calls) = configured(
            false,
            1,
            SessionLevelState::new(OperatingLevel::Admin, false),
            false,
        );
        preview_level(&dispatcher, "open", 1).unwrap();
        let before = calls.load(Ordering::SeqCst);
        let error = dispatcher
            .dispatch_with_context(
                "oracle_change_request",
                json!({"action":"open","base_edition":"ORA$BASE","child_edition":"TEST_CHILD"}),
                DispatchContext::default().with_lane_identity("open", 1),
            )
            .unwrap_err();
        assert_eq!(error.error_class, ErrorClass::RateLimited);
        assert_eq!(calls.load(Ordering::SeqCst), before);
    }

    #[test]
    fn require_impact_local_step_up_discloses_unwired_fields_before_mint() {
        let (dispatcher, calls) = configured(
            true,
            30,
            SessionLevelState::new(OperatingLevel::Admin, false),
            false,
        );
        let before = calls.load(Ordering::SeqCst);
        let response = preview_level(&dispatcher, "strict-local", 1).unwrap();
        assert!(response["confirmation"]["confirm"].is_string());
        assert_eq!(response["strict_impact"]["checked"], json!([]));
        assert_eq!(
            response["strict_impact"]["not_covered"],
            json!([
                "cost",
                "dependents",
                "effects",
                "locks",
                "reversibility",
                "rows",
                "sast"
            ])
        );
        assert_eq!(calls.load(Ordering::SeqCst), before);
    }

    #[test]
    fn preview_rate_limit_other_lane_unaffected_and_replacement_resets() {
        let (dispatcher, calls) = configured(
            false,
            1,
            SessionLevelState::new(OperatingLevel::Admin, false),
            false,
        );
        preview_level(&dispatcher, "one", 1).unwrap();
        assert_eq!(
            preview_level(&dispatcher, "one", 1)
                .unwrap_err()
                .error_class,
            ErrorClass::RateLimited
        );
        preview_level(&dispatcher, "two", 1).unwrap();
        preview_level(&dispatcher, "one", 2).unwrap();
        let before = calls.load(Ordering::SeqCst);
        assert_eq!(
            preview_level(&dispatcher, "one", 1)
                .unwrap_err()
                .error_class,
            ErrorClass::LeaseRequired
        );
        assert_eq!(calls.load(Ordering::SeqCst), before);
    }

    #[test]
    fn preview_rate_limit_ceiling_blocked_elevation_answers_ceiling_not_rate_limited() {
        // klec6: an exhausted lane must still get the precise, non-retryable
        // ceiling answer for an elevation that can never succeed, without
        // spending budget, while every preview that could proceed stays
        // rate-limited.
        let (dispatcher, calls) = configured(
            false,
            1,
            SessionLevelState::new(OperatingLevel::ReadWrite, false),
            false,
        );
        preview_level(&dispatcher, "capped", 1).unwrap();
        assert_eq!(
            preview_level(&dispatcher, "capped", 1)
                .unwrap_err()
                .error_class,
            ErrorClass::RateLimited
        );
        let before = calls.load(Ordering::SeqCst);
        for level in ["DDL", "ADMIN"] {
            let blocked = dispatcher
                .dispatch_with_context(
                    "oracle_set_session_level",
                    json!({"level":level,"ttl_seconds":60}),
                    DispatchContext::default().with_lane_identity("capped", 1),
                )
                .unwrap();
            assert_eq!(blocked["gate"]["decision"], "blocked", "{blocked}");
            assert_eq!(blocked["gate"]["reason"]["type"], "exceeds_ceiling");
            assert!(blocked["confirmation"].is_null(), "{blocked}");
            assert_eq!(blocked["session"]["max_level"], "READ_WRITE");
        }
        assert_eq!(calls.load(Ordering::SeqCst), before);
        let error = preview_level(&dispatcher, "capped", 1).unwrap_err();
        assert_eq!(error.error_class, ErrorClass::RateLimited);
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        // The generation fence still applies to the uncharged refusal.
        preview_level(&dispatcher, "capped", 2).unwrap();
        assert_eq!(
            dispatcher
                .dispatch_with_context(
                    "oracle_set_session_level",
                    json!({"level":"DDL","ttl_seconds":60}),
                    DispatchContext::default().with_lane_identity("capped", 1),
                )
                .unwrap_err()
                .error_class,
            ErrorClass::LeaseRequired
        );
    }

    #[test]
    fn preview_rate_limit_deferred_ceiling_charge_applies_when_ceiling_was_raised() {
        // klec6: admission skipped the charge because the target was above
        // the ceiling then; a profile switch raised it before the handler ran.
        // The handler must charge (and refuse an exhausted lane) before it
        // evaluates or mints anything.
        let (dispatcher, calls) = configured(
            false,
            1,
            SessionLevelState::new(OperatingLevel::Admin, false),
            false,
        );
        preview_level(&dispatcher, "raced", 1).unwrap();
        let before = calls.load(Ordering::SeqCst);
        let runtime = RuntimeBuilder::current_thread().build().unwrap();
        let error = runtime
            .block_on(async {
                let cx = Cx::current().unwrap();
                let recorded = std::cell::Cell::new(false);
                dispatcher
                    .dispatch_with_cx_inner_core(
                        &cx,
                        DispatchContext::default().with_lane_identity("raced", 1),
                        "oracle_set_session_level",
                        json!({"level":"DDL","ttl_seconds":60}),
                        &recorded,
                        PreviewAdmission::CeilingDeferred {
                            target: OperatingLevel::Ddl,
                        },
                    )
                    .await
            })
            .unwrap_err();
        assert_eq!(error.error_class, ErrorClass::RateLimited, "{error:?}");
        assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
        assert_eq!(calls.load(Ordering::SeqCst), before);
    }

    #[cfg(feature = "plsql-intelligence")]
    #[test]
    fn require_impact_profile_on_refuses_wired_locks_off_preserves_observation() {
        for strict in [false, true] {
            let (dispatcher, _) = configured(strict, 30, ddl_level(), true);
            let result = dispatcher.dispatch(
                "oracle_preview_sql",
                json!({"sql":"ALTER TABLE APP.T ADD N NUMBER"}),
            );
            if strict {
                let error = result.unwrap_err();
                assert_eq!(
                    error.error_class,
                    ErrorClass::ImpactAdvisoryUnavailable,
                    "{error:?}"
                );
                assert_eq!(error.impact_advisory.as_ref().unwrap().field, "locks");
                assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
            } else {
                let preview = result.unwrap();
                assert!(preview["execute_confirmation"]["confirm"].is_string());
                assert_eq!(preview["impact"]["locks"]["status"], "unavailable");
                assert!(preview.get("strict_impact").is_none());
            }
        }
    }

    #[cfg(feature = "plsql-intelligence")]
    #[test]
    fn require_impact_profile_cost_read_only_txn_on_refuses_off_mints() {
        let sql = "UPDATE APP.T SET C=1 WHERE ID=1";
        for strict in [false, true] {
            let state = Arc::new(ExecState::default());
            let config = OracleMcpConfig::from_toml_str(&format!(
                "[[profiles]]\nname='dev'\nconnect_string='synthetic/service'\nmax_level='READ_WRITE'\nrequire_impact={strict}\n"
            )).unwrap();
            let mut dispatcher = workspace_dispatcher(&state)
                .with_profile_drain_state(ProfileDrainState::from_config(config));
            let bound = dispatcher.state.get_mut().unwrap();
            let runtime = RuntimeBuilder::current_thread().build().unwrap();
            runtime.block_on(async {
                let cx = Cx::current().unwrap();
                bound
                    .read_only_backstop
                    .ensure_armed(
                        &cx,
                        bound.conn.as_ref(),
                        &SessionLevelState::new(OperatingLevel::ReadOnly, false),
                    )
                    .await
                    .unwrap();
            });
            let before = executed_statements(&state);
            let result =
                dispatcher.dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}));
            if strict {
                let error = result.unwrap_err();
                assert_eq!(
                    error.error_class,
                    ErrorClass::ImpactAdvisoryUnavailable,
                    "{error:?}"
                );
                let detail = error.impact_advisory.unwrap();
                assert_eq!(detail.field, "cost");
                assert_eq!(detail.reason, "read_only_txn");
                assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
            } else {
                let preview = result.unwrap();
                assert!(preview["execute_confirmation"]["confirm"].is_string());
                assert_eq!(
                    preview["impact"]["cost"],
                    json!({"status":"unavailable", "reason":"read_only_txn"})
                );
            }
            assert_eq!(
                executed_statements(&state),
                before,
                "cost preview must neither disarm the read-only transaction nor execute the candidate"
            );
        }
    }

    #[cfg(feature = "plsql-intelligence")]
    #[test]
    fn require_impact_never_relaxes_decisive() {
        let sql = "UPDATE APP.T SET C=1 WHERE ID=1";
        for strict in [false, true] {
            let state = Arc::new(ExecState::default());
            *state.impact_read_error.lock().unwrap() = Some(DbError::Query(
                "ORA-01031: synthetic decisive count unavailable".into(),
            ));
            let config = OracleMcpConfig::from_toml_str(&format!(
                "[[profiles]]\nname='dev'\nconnect_string='synthetic/service'\nmax_level='READ_WRITE'\nrequire_impact={strict}\n"
            )).unwrap();
            let dispatcher = workspace_dispatcher(&state)
                .with_profile_drain_state(ProfileDrainState::from_config(config));
            let error = dispatcher
                .dispatch("oracle_preview_sql", json!({"sql":sql,"commit":true}))
                .unwrap_err();
            assert_eq!(
                error.error_class,
                ErrorClass::ImpactDecisiveUnavailable,
                "{error:?}"
            );
            assert_eq!(error.impact_decisive.unwrap().field, "rows");
            assert_eq!(error.statement_outcome, Some(StatementOutcome::NotStarted));
            assert!(
                !executed_statements(&state)
                    .iter()
                    .any(|statement| statement.contains(sql))
            );
            assert_eq!(state.commits.load(Ordering::SeqCst), 0);
        }
    }

    #[cfg(feature = "plsql-intelligence")]
    #[test]
    fn require_impact_profile_on_mints_when_wired_producers_are_complete() {
        let (dispatcher, _) = configured(true, 30, ddl_level(), false);
        let preview = dispatcher
            .dispatch(
                "oracle_preview_sql",
                json!({"sql":"ALTER TABLE APP.T ADD N NUMBER"}),
            )
            .unwrap();
        assert!(preview["execute_confirmation"]["confirm"].is_string());
        assert!(
            preview["strict_impact"]["checked"]
                .as_array()
                .unwrap()
                .contains(&json!("locks"))
        );
        assert!(preview["strict_impact"]["not_covered"].is_array());
        for field in ["effects", "sast"] {
            assert!(
                preview["strict_impact"]["checked"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(field))
            );
            assert!(
                !preview["strict_impact"]["not_covered"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(field))
            );
        }
    }

    #[cfg(feature = "plsql-intelligence")]
    #[test]
    fn require_impact_checks_prepared_call_effects_before_mint() {
        let (dispatcher, _) = configured(true, 30, ddl_level(), false);
        let preview = dispatcher
            .dispatch(
                "oracle_preview_sql",
                json!({"sql":"BEGIN SYS.DBMS_OUTPUT.PUT_LINE('preview'); END;", "commit":true}),
            )
            .unwrap();
        assert!(preview["execute_confirmation"]["confirm"].is_string());
        assert_eq!(preview["impact"]["effects"]["status"], "computed");
        assert!(
            preview["strict_impact"]["checked"]
                .as_array()
                .unwrap()
                .contains(&json!("effects"))
        );
        assert!(
            !preview["strict_impact"]["not_covered"]
                .as_array()
                .unwrap()
                .contains(&json!("effects"))
        );
    }

    #[test]
    fn require_impact_cannot_be_disabled_by_call_arguments() {
        let (dispatcher, calls) = configured(true, 30, ddl_level(), false);
        let before = calls.load(Ordering::SeqCst);
        let error = dispatcher
            .dispatch(
                "oracle_preview_sql",
                json!({"sql":"ALTER TABLE APP.T ADD N NUMBER", "require_impact":false}),
            )
            .unwrap_err();
        assert_eq!(error.error_class, ErrorClass::InvalidArguments);
        assert_eq!(calls.load(Ordering::SeqCst), before);
    }
}
