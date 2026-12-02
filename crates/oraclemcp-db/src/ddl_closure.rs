//! Bounded, current-container DDL system-trigger collection. ALL_TRIGGERS alone
//! never proves DATABASE-trigger absence; the authoritative snapshot uses DBA_TRIGGERS.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use asupersync::Cx;
use oraclemcp_guard::ddl_closure::*;
use oraclemcp_guard::mutation_closure::{
    MutationComputation, MutationDatabaseIdentity, MutationUnavailableReason as Unknown,
};
use oraclemcp_guard::{RoutineEffect, RoutineEffectsV1};
use sha2::{Digest, Sha256};

use crate::mutation_closure::{
    MutationEffectOracle, MutationRoutineUse, read_mutation_routine_source,
};
use crate::{
    CatalogQueryId, OracleConnection, OracleRow, read_closure_database_identity, run_catalog_query,
};

/// A bounded snapshot includes a sentinel row; exhausting it is Unknown.
pub const MAX_DDL_TRIGGER_ROWS: usize = 256;
const MAX_SOURCE_ROWS: usize = 16_384;
const MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024;

fn digest(bytes: &[u8]) -> String {
    let mut hash = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(&mut hash, "{byte:02x}").expect("String write");
    }
    hash
}

fn rows_digest(rows: &[OracleRow]) -> String {
    let mut canonical: Vec<Vec<u8>> = rows
        .iter()
        .map(|row| {
            let cells: BTreeMap<_, _> = row
                .columns
                .iter()
                .map(|(name, cell)| (name, (cell, cell.source_length)))
                .collect();
            serde_json::to_vec(&cells).expect("serializable catalog cells")
        })
        .collect();
    canonical.sort();
    digest(&serde_json::to_vec(&canonical).expect("serializable rows"))
}

fn optional(row: &OracleRow, column: &str) -> Result<Option<String>, Unknown> {
    let cell = row.cell(column).ok_or(Unknown::CatalogIncomplete)?;
    if cell.bytes.is_some()
        || cell.structured.is_some()
        || cell.structured_contract_version.is_some()
        || cell.nested_result.is_some()
        || cell
            .source_length
            .is_some_and(|length| length > cell.value.as_deref().unwrap_or("").chars().count())
    {
        return Err(Unknown::CatalogIncomplete);
    }
    Ok(cell.value.clone())
}

fn required(row: &OracleRow, column: &str) -> Result<String, Unknown> {
    optional(row, column)?
        .filter(|value| !value.is_empty())
        .ok_or(Unknown::CatalogIncomplete)
}

/// Oracle blank-pads several dictionary discriminators. Normalize only those
/// fixed spellings; identifier and expression bytes retain their exact meaning.
fn discriminator(row: &OracleRow, column: &str) -> Result<String, Unknown> {
    let value = required(row, column)?;
    let value = value.trim_end_matches(' ');
    if value.is_empty() {
        return Err(Unknown::CatalogIncomplete);
    }
    Ok(value.to_owned())
}

fn hash_is_valid(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn event_set(text: &str) -> Result<BTreeSet<DdlEvent>, Unknown> {
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return Err(Unknown::CatalogIncomplete);
    }
    let mut result = BTreeSet::new();
    let mut database_event = false;
    for event in normalized.split(" OR ") {
        if let Some(event) = DdlEvent::from_catalog(event) {
            if !result.insert(event) {
                return Err(Unknown::CatalogIncomplete);
            }
        } else if matches!(
            event,
            "LOGON"
                | "LOGOFF"
                | "STARTUP"
                | "SHUTDOWN"
                | "DB_ROLE_CHANGE"
                | "SUSPEND"
                | "CLONE"
                | "UNPLUG"
                | "SET CONTAINER"
        ) {
            database_event = true;
        } else {
            return Err(Unknown::UnsupportedMechanism);
        }
    }
    if database_event && !result.is_empty() && !result.contains(&DdlEvent::ServerError) {
        return Err(Unknown::UnsupportedMechanism);
    }
    Ok(result)
}

fn selected_trigger(
    row: &OracleRow,
    closure: &DdlEffectClosureV1,
) -> Result<Option<DdlTriggerFact>, Unknown> {
    let status = discriminator(row, "STATUS")?;
    if status == "DISABLED" {
        return Ok(None);
    }
    if status != "ENABLED" {
        return Err(Unknown::CatalogIncomplete);
    }
    let scope = match discriminator(row, "BASE_OBJECT_TYPE")?.as_str() {
        "SCHEMA" => DdlTriggerScope::Schema,
        "DATABASE" => DdlTriggerScope::Database,
        _ => return Err(Unknown::CatalogIncomplete),
    };
    // A SCHEMA trigger belongs to TABLE_OWNER, which can differ from OWNER.
    // It fires for the connected schema, not the DDL target's object owner:
    // https://docs.oracle.com/en/database/oracle/oracle-database/21/lnpls/CREATE-TRIGGER-statement.html
    let schema = optional(row, "TABLE_OWNER")?;
    if scope == DdlTriggerScope::Schema {
        if schema.as_deref().is_none_or(str::is_empty) {
            return Err(Unknown::CatalogIncomplete);
        }
        if schema != closure.session_user {
            return Ok(None);
        }
    }
    let events = event_set(&discriminator(row, "TRIGGERING_EVENT")?)?;
    if !events.contains(&closure.event)
        && !events.contains(&DdlEvent::Ddl)
        && !events.contains(&DdlEvent::ServerError)
    {
        return Ok(None);
    }
    let timing = discriminator(row, "TRIGGER_TYPE")?;
    if !matches!(timing.as_str(), "BEFORE EVENT" | "AFTER EVENT")
        || (events.contains(&DdlEvent::ServerError) && timing != "AFTER EVENT")
        || discriminator(row, "ACTION_TYPE")? != "PL/SQL"
        || discriminator(row, "CROSSEDITION")? != "NO"
    {
        return Err(Unknown::UnsupportedMechanism);
    }
    let predicate =
        DdlPredicate::from_catalog(optional(row, "WHEN_CLAUSE")?.as_deref(), &closure.object);
    Ok(Some(DdlTriggerFact {
        owner: required(row, "OWNER")?,
        name: required(row, "TRIGGER_NAME")?,
        object_id: 0,
        last_ddl_time: String::new(),
        scope,
        schema,
        timing,
        events,
        status,
        predicate,
        metadata_sha256: rows_digest(std::slice::from_ref(row)),
        source_sha256: None,
        routine_closure_fingerprint: None,
        effects: RoutineEffectsV1::new([RoutineEffect::Unknown]),
        computation: MutationComputation::Unavailable {
            reason: Unknown::EffectProofUnavailable,
        },
    }))
}

async fn context(cx: &Cx, conn: &dyn OracleConnection) -> Result<(String, String), Unknown> {
    let rows = run_catalog_query(cx, conn, CatalogQueryId::DdlSessionContext, &[])
        .await
        .map_err(|_| Unknown::CatalogUnreadable)?;
    let [row] = rows.as_slice() else {
        return Err(Unknown::CatalogIncomplete);
    };
    Ok((
        required(row, "SESSION_USER")?,
        required(row, "CURRENT_SCHEMA")?,
    ))
}

async fn snapshot(cx: &Cx, conn: &dyn OracleConnection) -> Result<Vec<OracleRow>, Unknown> {
    let rows = run_catalog_query(
        cx,
        conn,
        CatalogQueryId::DdlTriggers,
        &[((MAX_DDL_TRIGGER_ROWS + 1) as i64).into()],
    )
    .await
    .map_err(|_| Unknown::CatalogUnreadable)?;
    if rows.len() > MAX_DDL_TRIGGER_ROWS {
        return Err(Unknown::RowCapExhausted);
    }
    Ok(rows)
}

async fn platform_drop_identity(
    cx: &Cx,
    conn: &dyn OracleConnection,
    owner: &str,
    name: &str,
) -> Result<Option<PlatformDdlTrigger>, Unknown> {
    let rows = match run_catalog_query(
        cx,
        conn,
        CatalogQueryId::DdlDropTriggerIdentity,
        &[owner.into(), name.into()],
    )
    .await
    {
        Ok(rows) => rows,
        // A missing grant for the optional platform lookup leaves the
        // ordinary, independent full trigger proof mandatory.
        Err(error)
            if matches!(
                oraclemcp_error::parse_ora_code(&error.to_string()),
                Some(942 | 1031)
            ) =>
        {
            return Ok(None);
        }
        Err(_) => return Err(Unknown::CatalogUnreadable),
    };
    let row = match rows.as_slice() {
        [] => return Ok(None),
        [row] => row,
        _ => return Err(Unknown::CatalogIncomplete),
    };
    if required(row, "OWNER")? != owner || required(row, "OBJECT_NAME")? != name {
        return Err(Unknown::IdentityMismatch);
    }
    if discriminator(row, "STATUS")? != "VALID" {
        return Err(Unknown::CatalogIncomplete);
    }
    if discriminator(row, "ORACLE_MAINTAINED")? != "Y"
        || (owner != "SYS" && optional(row, "OWNER_ORACLE_MAINTAINED")?.as_deref() != Some("Y"))
    {
        return Ok(None);
    }
    let object_id = required(row, "OBJECT_ID")?
        .parse::<u64>()
        .ok()
        .filter(|id| *id != 0)
        .ok_or(Unknown::CatalogIncomplete)?;
    Ok(Some(PlatformDdlTrigger {
        owner: owner.to_owned(),
        name: name.to_owned(),
        object_id,
        last_ddl_time: required(row, "LAST_DDL_TIME")?,
    }))
}

/// Collect with a consumer-supplied engine binding, preserving typed uncertainty.
/// A profile without positive DATABASE-trigger visibility gets Unknown even
/// when it can read its own SCHEMA triggers. Consumers recollect at apply.
pub async fn collect_ddl_effect_closure(
    cx: &Cx,
    conn: &dyn OracleConnection,
    event: DdlEvent,
    object: DdlObject,
    container: &str,
    effects: &dyn MutationEffectOracle,
) -> DdlEffectClosureV1 {
    collect_for_event(
        cx,
        conn,
        DdlEffectClosureV1::new(event, object),
        container,
        effects,
        false,
    )
    .await
}

/// Default governed DROP only. Verify each platform trigger's dictionary
/// identity; every other selected trigger follows the full source proof.
pub async fn collect_governed_drop_closure(
    cx: &Cx,
    conn: &dyn OracleConnection,
    object: DdlObject,
    container: &str,
    effects: &dyn MutationEffectOracle,
) -> DdlEffectClosureV1 {
    collect_for_event(
        cx,
        conn,
        DdlEffectClosureV1::new(DdlEvent::Drop, object),
        container,
        effects,
        true,
    )
    .await
}

async fn collect_for_event(
    cx: &Cx,
    conn: &dyn OracleConnection,
    mut closure: DdlEffectClosureV1,
    container: &str,
    effects: &dyn MutationEffectOracle,
    governed_drop: bool,
) -> DdlEffectClosureV1 {
    if container.is_empty()
        || matches!(closure.event, DdlEvent::Ddl | DdlEvent::ServerError)
        || [
            &closure.object.owner,
            &closure.object.name,
            &closure.object.object_type,
        ]
        .iter()
        .any(|value| value.is_empty() || value.len() > 128 || value.contains('\0'))
    {
        closure.unavailable.insert(Unknown::InvalidInput);
        return closure;
    }
    if let Err(reason) = collect(cx, conn, container, effects, &mut closure, governed_drop).await {
        closure.unavailable.insert(reason);
    }
    closure
}

async fn collect(
    cx: &Cx,
    conn: &dyn OracleConnection,
    container: &str,
    effects: &dyn MutationEffectOracle,
    closure: &mut DdlEffectClosureV1,
    governed_drop: bool,
) -> Result<(), Unknown> {
    let identity = read_closure_database_identity(cx, conn)
        .await
        .map_err(|_| Unknown::CatalogUnreadable)?;
    if identity.container != container {
        return Err(Unknown::IdentityMismatch);
    }
    closure.database = Some(MutationDatabaseIdentity {
        dbid: identity.dbid.clone(),
        container: identity.container.clone(),
        edition: identity.edition.clone(),
    });
    let session = context(cx, conn).await?;
    closure.session_user = Some(session.0.clone());
    closure.current_schema = Some(session.1.clone());
    let rows = snapshot(cx, conn).await?;
    closure.database_triggers_visible = true;
    closure.catalog_row_count = rows.len() as u32;
    closure.catalog_sha256 = Some(rows_digest(&rows));
    let mut seen = BTreeSet::new();
    let mut source_rows = 0usize;
    let mut source_bytes = 0usize;
    for row in &rows {
        let mut fact = match selected_trigger(row, closure) {
            Ok(Some(fact)) => fact,
            Ok(None) => continue,
            Err(reason) => {
                closure.unavailable.insert(reason);
                continue;
            }
        };
        if !seen.insert((fact.owner.clone(), fact.name.clone())) {
            return Err(Unknown::CatalogIncomplete);
        }
        if governed_drop
            && (fact.events.contains(&DdlEvent::Drop) || fact.events.contains(&DdlEvent::Ddl))
            && let Some(identity) =
                platform_drop_identity(cx, conn, &fact.owner, &fact.name).await?
        {
            closure.platform_triggers.insert(identity);
            continue;
        }
        let result = async {
            let mut source =
                read_mutation_routine_source(cx, conn, &fact.owner, &fact.name, "TRIGGER", None)
                    .await?;
            source.use_context = MutationRoutineUse::DdlTrigger;
            fact.object_id = source.object_id;
            fact.last_ddl_time = source.last_ddl_time.clone();
            fact.source_sha256 = Some(source.source_sha256.clone());
            source_rows = source_rows.saturating_add(source.source_line_count);
            source_bytes = source_bytes.saturating_add(source.source.len());
            if source_rows > MAX_SOURCE_ROWS || source_bytes > MAX_SOURCE_BYTES {
                return Err(Unknown::ClosureCapExhausted);
            }
            if matches!(fact.predicate, DdlPredicate::Unknown { .. }) {
                return Err(Unknown::UnsupportedMechanism);
            }
            let proof = effects.prove_source(cx, conn, &source).await?;
            if proof.source_sha256 != source.source_sha256
                || proof.use_context != MutationRoutineUse::DdlTrigger
                || !hash_is_valid(&proof.closure_fingerprint)
            {
                return Err(Unknown::EffectSourceMismatch);
            }
            fact.effects = proof.effects;
            fact.routine_closure_fingerprint = Some(proof.closure_fingerprint);
            if fact
                .effects
                .iter()
                .any(|effect| effect == RoutineEffect::Unknown)
            {
                return Err(Unknown::EffectProofUnavailable);
            }
            let mut fresh =
                read_mutation_routine_source(cx, conn, &fact.owner, &fact.name, "TRIGGER", None)
                    .await?;
            fresh.use_context = MutationRoutineUse::DdlTrigger;
            if source != fresh {
                return Err(Unknown::EffectSourceMismatch);
            }
            Ok(())
        }
        .await;
        match result {
            Ok(()) => fact.computation = MutationComputation::Computed,
            Err(reason) => {
                fact.computation = MutationComputation::Unavailable { reason };
                closure.unavailable.insert(reason);
            }
        }
        closure.triggers.push(fact);
    }
    for bound in &closure.platform_triggers {
        if platform_drop_identity(cx, conn, &bound.owner, &bound.name)
            .await?
            .as_ref()
            != Some(bound)
        {
            return Err(Unknown::IdentityMismatch);
        }
    }
    if rows_digest(&snapshot(cx, conn).await?) != closure.catalog_sha256.clone().unwrap_or_default()
        || context(cx, conn).await? != session
        || read_closure_database_identity(cx, conn)
            .await
            .map_err(|_| Unknown::CatalogUnreadable)?
            != identity
    {
        return Err(Unknown::EffectSourceMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mutation_closure::{MutationRoutineProof, MutationRoutineSource};
    use crate::{DbError, OracleBackend, OracleBind, OracleCell, OracleConnectionInfo};
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn row(cells: &[(&str, Option<&str>)]) -> OracleRow {
        OracleRow {
            columns: cells
                .iter()
                .map(|(key, value)| {
                    (
                        (*key).into(),
                        OracleCell::new("VARCHAR2", value.map(str::to_owned)),
                    )
                })
                .collect(),
        }
    }

    fn trigger(event: &str) -> OracleRow {
        row(&[
            ("OWNER", Some("OWNER_OF_TRIGGER")),
            ("TRIGGER_NAME", Some("DDL_TR")),
            ("TABLE_OWNER", Some("APP")),
            ("BASE_OBJECT_TYPE", Some("SCHEMA")),
            ("TRIGGER_TYPE", Some("BEFORE EVENT")),
            ("TRIGGERING_EVENT", Some(event)),
            ("STATUS", Some("ENABLED")),
            ("ACTION_TYPE", Some("PL/SQL")),
            ("WHEN_CLAUSE", None),
            ("CROSSEDITION", Some("NO")),
        ])
    }

    fn set(row: &mut OracleRow, column: &str, value: &str) {
        row.columns
            .iter_mut()
            .find(|(key, _)| key == column)
            .unwrap()
            .1 = OracleCell::new("VARCHAR2", Some(value.into()));
    }

    #[derive(Default)]
    struct Catalog {
        rows: Vec<OracleRow>,
        drop_object: Option<OracleRow>,
        drop_lookup_denied: bool,
        denied: bool,
        source_missing: bool,
        source_changes: bool,
        catalog_changes: bool,
        source_reads: AtomicUsize,
        snapshot_reads: AtomicUsize,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for Catalog {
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
            Ok(OracleConnectionInfo::default())
        }
        async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
            panic!("collector must not execute DDL")
        }
        async fn commit(&self, _: &Cx) -> Result<(), DbError> {
            panic!("collector must not commit")
        }
        async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
            Ok(())
        }
        async fn query_rows(
            &self,
            _: &Cx,
            sql: &str,
            _: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            if sql == CatalogQueryId::ClosureIdentity.spec().sql {
                return Ok(vec![row(&[
                    ("DBID", Some("1")),
                    ("CONTAINER_NAME", Some("FREEPDB1")),
                    ("EDITION_NAME", Some("ORA$BASE")),
                ])]);
            }
            if sql == CatalogQueryId::DdlSessionContext.spec().sql {
                return Ok(vec![row(&[
                    ("SESSION_USER", Some("APP")),
                    ("CURRENT_SCHEMA", Some("OTHER")),
                ])]);
            }
            if sql == CatalogQueryId::DdlTriggers.spec().sql {
                if self.denied {
                    return Err(DbError::ServerQuery(
                        "ORA-00942: table or view does not exist".into(),
                    ));
                }
                let mut rows = self.rows.clone();
                if self.snapshot_reads.fetch_add(1, Ordering::Relaxed) > 0 && self.catalog_changes {
                    rows.clear();
                }
                return Ok(rows);
            }
            if sql == CatalogQueryId::DdlDropTriggerIdentity.spec().sql {
                if self.drop_lookup_denied {
                    return Err(DbError::ServerQuery(
                        "ORA-01031: insufficient privileges".into(),
                    ));
                }
                return Ok(self.drop_object.iter().cloned().collect());
            }
            if sql == CatalogQueryId::ClosureMemberObject.spec().sql {
                return Ok(vec![row(&[
                    ("OBJECT_ID", Some("42")),
                    ("LAST_DDL_TIME", Some("2026-10-31T00:00:00")),
                    ("STATUS", Some("VALID")),
                ])]);
            }
            if sql == CatalogQueryId::ClosureCompilerSettings.spec().sql {
                return Ok(vec![row(&[
                    ("PLSQL_OPTIMIZE_LEVEL", Some("2")),
                    ("PLSQL_CODE_TYPE", Some("INTERPRETED")),
                    ("PLSQL_DEBUG", Some("FALSE")),
                    ("PLSQL_WARNINGS", Some("DISABLE:ALL")),
                    ("PLSQL_CCFLAGS", None),
                    ("NLS_LENGTH_SEMANTICS", Some("BYTE")),
                    ("PLSCOPE_SETTINGS", Some("IDENTIFIERS:NONE")),
                ])]);
            }
            if sql == CatalogQueryId::ClosureSource.spec().sql {
                if self.source_missing {
                    return Ok(vec![]);
                }
                let changed =
                    self.source_reads.fetch_add(1, Ordering::Relaxed) > 0 && self.source_changes;
                return Ok(vec![row(&[
                    ("LINE", Some("1")),
                    (
                        "TEXT",
                        Some(if changed {
                            "TRIGGER DDL_TR BEFORE CREATE ON SCHEMA BEGIN NULL; NULL; END;\n"
                        } else {
                            "TRIGGER DDL_TR BEFORE CREATE ON SCHEMA BEGIN NULL; END;\n"
                        }),
                    ),
                ])]);
            }
            panic!("unexpected catalog query: {sql}");
        }
    }

    struct Effects {
        wrong_source: bool,
    }
    #[async_trait::async_trait(?Send)]
    impl MutationEffectOracle for Effects {
        async fn prove_source(
            &self,
            _: &Cx,
            _: &dyn OracleConnection,
            source: &MutationRoutineSource,
        ) -> Result<MutationRoutineProof, Unknown> {
            assert_eq!(source.use_context, MutationRoutineUse::DdlTrigger);
            Ok(MutationRoutineProof {
                use_context: source.use_context,
                source_sha256: if self.wrong_source {
                    "e".repeat(64)
                } else {
                    source.source_sha256.clone()
                },
                closure_fingerprint: "d".repeat(64),
                effects: RoutineEffectsV1::new([RoutineEffect::ReadDb]),
                mutations: Vec::new(),
            })
        }
    }

    fn collect_test(catalog: &Catalog, effects: &Effects) -> DdlEffectClosureV1 {
        collect_test_event(catalog, effects, DdlEvent::Create)
    }

    fn collect_test_event(
        catalog: &Catalog,
        effects: &Effects,
        event: DdlEvent,
    ) -> DdlEffectClosureV1 {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let cx = Cx::current().expect("Cx");
            collect_ddl_effect_closure(
                &cx,
                catalog,
                event,
                DdlObject {
                    owner: "OTHER".into(),
                    name: "T".into(),
                    object_type: "TABLE".into(),
                },
                "FREEPDB1",
                effects,
            )
            .await
        })
    }

    fn supported(rows: Vec<OracleRow>) -> DdlEffectClosureV1 {
        collect_test(
            &Catalog {
                rows,
                ..Default::default()
            },
            &Effects {
                wrong_source: false,
            },
        )
    }

    #[test]
    fn governed_drop_requires_maintained_valid_trigger_and_platform_owner() {
        let runtime = asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            let cx = Cx::current().unwrap();
            for (owner, maintained, schema, status, event, qualifies) in [
                ("SYS", "Y", "N", "VALID", "DROP", true),
                ("ORACLE_COMPONENT", "Y", "Y", "VALID", "DDL", true),
                ("SYS", "N", "Y", "VALID", "DROP", false),
                ("APP", "Y", "N", "VALID", "DROP", false),
                ("SYS", "Y", "Y", "INVALID", "DROP", false),
                ("SYS", "Y", "Y", "VALID", "ERROR", false),
            ] {
                let mut selected = trigger(event);
                set(&mut selected, "TRIGGER_TYPE", "AFTER EVENT");
                set(&mut selected, "OWNER", owner);
                let catalog = Catalog {
                    rows: vec![selected],
                    drop_object: Some(row(&[
                        ("OWNER", Some(owner)),
                        ("OBJECT_NAME", Some("DDL_TR")),
                        ("OBJECT_ID", Some("92")),
                        ("LAST_DDL_TIME", Some("2026-10-31T12:00:00")),
                        ("ORACLE_MAINTAINED", Some(maintained)),
                        ("OWNER_ORACLE_MAINTAINED", Some(schema)),
                        ("STATUS", Some(status)),
                    ])),
                    source_missing: true,
                    ..Default::default()
                };
                let object = DdlObject {
                    owner: "APP".into(),
                    name: "T".into(),
                    object_type: "TABLE".into(),
                };
                let closure = collect_governed_drop_closure(
                    &cx,
                    &catalog,
                    object.clone(),
                    "FREEPDB1",
                    &Effects {
                        wrong_source: false,
                    },
                )
                .await;
                assert_eq!(
                    closure.admit_governed_drop().is_ok(),
                    qualifies,
                    "{owner}/{maintained}/{schema}/{status}"
                );
                assert_eq!(closure.platform_triggers.len(), usize::from(qualifies));
                assert!(closure.admit().is_err());
                if qualifies {
                    let identity = closure.platform_triggers.first().unwrap();
                    assert_eq!(
                        (
                            &*identity.owner,
                            &*identity.name,
                            identity.object_id,
                            &*identity.last_ddl_time
                        ),
                        (owner, "DDL_TR", 92, "2026-10-31T12:00:00")
                    );
                    let strict = collect_ddl_effect_closure(
                        &cx,
                        &catalog,
                        DdlEvent::Drop,
                        object,
                        "FREEPDB1",
                        &Effects {
                            wrong_source: false,
                        },
                    )
                    .await;
                    assert!(strict.platform_triggers.is_empty());
                    assert_eq!(strict.admit(), Err(DdlClosureRefusal::Unknown));
                } else if status == "VALID" {
                    let mut with_source = Catalog {
                        source_missing: false,
                        ..catalog
                    };
                    let proved = collect_governed_drop_closure(
                        &cx,
                        &with_source,
                        object.clone(),
                        "FREEPDB1",
                        &Effects {
                            wrong_source: false,
                        },
                    )
                    .await;
                    assert!(proved.platform_triggers.is_empty());
                    assert_eq!(proved.triggers.len(), 1);
                    assert_eq!(
                        proved.admit_governed_drop(),
                        Ok(oraclemcp_guard::OperatingLevel::ReadOnly)
                    );
                    with_source.drop_lookup_denied = true;
                    let proved = collect_governed_drop_closure(
                        &cx,
                        &with_source,
                        object,
                        "FREEPDB1",
                        &Effects {
                            wrong_source: false,
                        },
                    )
                    .await;
                    assert!(proved.platform_triggers.is_empty());
                    assert_eq!(
                        proved.admit(),
                        Ok(oraclemcp_guard::OperatingLevel::ReadOnly)
                    );
                }
            }
        });
    }

    #[test]
    fn ddl_closure_catch_all_ddl_trigger_fires_for_create() {
        let closure = supported(vec![trigger("DDL")]);
        assert!(closure.is_complete());
        assert_eq!(closure.triggers.len(), 1);
        assert_eq!(closure.triggers[0].events, BTreeSet::from([DdlEvent::Ddl]));
    }

    #[test]
    fn ddl_closure_before_create_on_schema_collected() {
        let mut row = trigger("CREATE OR ALTER ");
        set(&mut row, "ACTION_TYPE", "PL/SQL     ");
        let closure = supported(vec![row]);
        assert_eq!(
            closure.admit(),
            Ok(oraclemcp_guard::OperatingLevel::ReadOnly)
        );
        assert_eq!(closure.triggers[0].owner, "OWNER_OF_TRIGGER");
        assert_eq!(closure.triggers[0].schema.as_deref(), Some("APP"));
        assert_ne!(closure.session_user, closure.current_schema);
        assert_ne!(closure.object.owner, closure.session_user.clone().unwrap());
    }

    #[test]
    fn ddl_closure_disabled_trigger_excluded() {
        let mut row = trigger("DDL");
        set(&mut row, "STATUS", "DISABLED");
        let closure = supported(vec![row]);
        assert!(closure.triggers.is_empty());
        assert_eq!(
            closure.admit(),
            Ok(oraclemcp_guard::OperatingLevel::ReadOnly)
        );
    }

    #[test]
    fn ddl_closure_database_trigger_padded_discriminators_collected() {
        let mut padded = trigger("CREATE OR ALTER   ");
        for (column, value) in [
            ("BASE_OBJECT_TYPE", "DATABASE        "),
            ("TRIGGER_TYPE", "BEFORE EVENT    "),
            ("STATUS", "ENABLED    "),
            ("ACTION_TYPE", "PL/SQL     "),
            ("CROSSEDITION", "NO    "),
        ] {
            set(&mut padded, column, value);
        }
        let closure = supported(vec![padded.clone()]);
        assert!(closure.is_complete(), "{:?}", closure.unavailable);
        assert_eq!(closure.triggers.len(), 1);
        assert_eq!(closure.triggers[0].scope, DdlTriggerScope::Database);
        assert_eq!(closure.triggers[0].status, "ENABLED");
        assert_eq!(closure.triggers[0].timing, "BEFORE EVENT");
        assert_eq!(
            closure.triggers[0].events,
            BTreeSet::from([DdlEvent::Create, DdlEvent::Alter])
        );
        set(&mut padded, "STATUS", "DISABLED    ");
        let disabled = supported(vec![padded]);
        assert!(disabled.is_complete());
        assert!(disabled.triggers.is_empty());
    }

    #[test]
    fn ddl_closure_servererror_trigger_is_collected_for_every_ddl_event() {
        let effects = Effects {
            wrong_source: false,
        };
        for scope in ["SCHEMA", "DATABASE        "] {
            for event in [
                DdlEvent::Create,
                DdlEvent::Alter,
                DdlEvent::Drop,
                DdlEvent::Truncate,
                DdlEvent::Rename,
                DdlEvent::Grant,
                DdlEvent::Revoke,
                DdlEvent::Comment,
                DdlEvent::Analyze,
                DdlEvent::Audit,
                DdlEvent::Noaudit,
                DdlEvent::AssociateStatistics,
                DdlEvent::DisassociateStatistics,
            ] {
                let mut row = trigger("ERROR   ");
                set(&mut row, "BASE_OBJECT_TYPE", scope);
                set(&mut row, "TRIGGER_TYPE", "AFTER EVENT   ");
                let catalog = Catalog {
                    rows: vec![row.clone()],
                    ..Default::default()
                };
                let closure = collect_test_event(&catalog, &effects, event);
                assert!(
                    closure.is_complete(),
                    "{scope} {event:?}: {:?}",
                    closure.unavailable
                );
                assert_eq!(closure.triggers.len(), 1);
                assert_eq!(
                    closure.triggers[0].events,
                    BTreeSet::from([DdlEvent::ServerError])
                );
                set(&mut row, "STATUS", "DISABLED   ");
                let disabled = collect_test_event(
                    &Catalog {
                        rows: vec![row],
                        ..Default::default()
                    },
                    &effects,
                    event,
                );
                assert!(disabled.is_complete());
                assert!(disabled.triggers.is_empty());
            }
        }
        let mut other_schema = trigger("ERROR");
        set(&mut other_schema, "TABLE_OWNER", "APP ");
        set(&mut other_schema, "TRIGGER_TYPE", "AFTER EVENT");
        assert!(
            supported(vec![other_schema]).triggers.is_empty(),
            "schema identifiers must not be trimmed"
        );
        let mut mixed = trigger("LOGON OR ERROR");
        set(&mut mixed, "TRIGGER_TYPE", "AFTER EVENT");
        assert_eq!(supported(vec![mixed]).triggers.len(), 1);
        let invalid = collect_test_event(&Catalog::default(), &effects, DdlEvent::ServerError);
        assert!(invalid.unavailable.contains(&Unknown::InvalidInput));
    }

    #[test]
    fn ddl_closure_database_trigger_invisible_is_unknown() {
        let closure = collect_test(
            &Catalog {
                denied: true,
                ..Default::default()
            },
            &Effects {
                wrong_source: false,
            },
        );
        assert!(!closure.database_triggers_visible);
        assert_eq!(closure.admit(), Err(DdlClosureRefusal::Unknown));
    }

    #[test]
    fn ddl_closure_database_trigger_collected_and_unrelated_event_excluded() {
        let mut db = trigger("CREATE");
        set(&mut db, "BASE_OBJECT_TYPE", "DATABASE");
        set(&mut db, "TABLE_OWNER", "UNRELATED");
        let mut other = trigger("DROP");
        set(&mut other, "TRIGGER_NAME", "OTHER");
        let closure = supported(vec![db, other]);
        assert!(closure.is_complete());
        assert_eq!(closure.triggers.len(), 1);
        assert_eq!(closure.triggers[0].scope, DdlTriggerScope::Database);
    }

    #[test]
    fn ddl_closure_missing_or_unknown_trigger_facts_are_unknown() {
        for column in [
            "STATUS",
            "BASE_OBJECT_TYPE",
            "TABLE_OWNER",
            "TRIGGER_TYPE",
            "TRIGGERING_EVENT",
            "ACTION_TYPE",
            "WHEN_CLAUSE",
            "CROSSEDITION",
        ] {
            let mut incomplete = trigger("CREATE");
            incomplete.columns.retain(|(name, _)| name != column);
            assert_eq!(
                supported(vec![incomplete]).admit(),
                Err(DdlClosureRefusal::Unknown),
                "{column}"
            );
        }
        for (column, value) in [
            ("STATUS", "UNKNOWN"),
            ("TRIGGER_TYPE", "INSTEAD OF"),
            ("TRIGGERING_EVENT", "FUTURE_EVENT"),
            ("ACTION_TYPE", "CALL"),
            ("WHEN_CLAUSE", "APP.F() = 1"),
            ("CROSSEDITION", "FORWARD"),
        ] {
            let mut row = trigger("CREATE");
            set(&mut row, column, value);
            assert_eq!(
                supported(vec![row]).admit(),
                Err(DdlClosureRefusal::Unknown),
                "{column}"
            );
        }
    }

    #[test]
    fn ddl_closure_source_effect_and_catalog_changes_are_unknown() {
        for catalog in [
            Catalog {
                rows: vec![trigger("CREATE")],
                source_missing: true,
                ..Default::default()
            },
            Catalog {
                rows: vec![trigger("CREATE")],
                source_changes: true,
                ..Default::default()
            },
            Catalog {
                rows: vec![trigger("CREATE")],
                catalog_changes: true,
                ..Default::default()
            },
        ] {
            assert_eq!(
                collect_test(
                    &catalog,
                    &Effects {
                        wrong_source: false
                    }
                )
                .admit(),
                Err(DdlClosureRefusal::Unknown)
            );
        }
        let catalog = Catalog {
            rows: vec![trigger("CREATE")],
            ..Default::default()
        };
        assert_eq!(
            collect_test(&catalog, &Effects { wrong_source: true }).admit(),
            Err(DdlClosureRefusal::Unknown)
        );
    }

    #[test]
    fn ddl_closure_row_cap_and_truncated_when_clause_are_unknown() {
        let closure = supported(vec![trigger("CREATE"); MAX_DDL_TRIGGER_ROWS + 1]);
        assert!(closure.unavailable.contains(&Unknown::RowCapExhausted));
        let mut truncated = trigger("CREATE");
        let cell = &mut truncated
            .columns
            .iter_mut()
            .find(|(name, _)| name == "WHEN_CLAUSE")
            .unwrap()
            .1;
        cell.value = Some("ora_dict_obj_name = 'T'".into());
        cell.source_length = Some(4000);
        assert_eq!(
            supported(vec![truncated]).admit(),
            Err(DdlClosureRefusal::Unknown)
        );
    }
}
