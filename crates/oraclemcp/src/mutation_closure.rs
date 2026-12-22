//! Real engine binding for the database mutation collector's source-proof port.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write;

use asupersync::Cx;
use oraclemcp_db::mutation_closure::{
    MAX_MUTATION_SCOPES, MAX_MUTATION_SOURCE_BYTES, MAX_MUTATION_TOTAL_ROWS, MutationEffectOracle,
    MutationRequest, MutationRoutineProof, MutationRoutineSource, MutationRoutineUse,
    read_mutation_routine_source, read_pinned_mutation_routine_source,
};
use oraclemcp_db::{
    CatalogQueryId, FgaClosure, FgaStatementKind, OracleConnection, OracleRow, fga_closure,
    observe_relation_security, read_closure_database_identity, resolved_relations_read_purity,
    run_catalog_query,
};
use oraclemcp_guard::mutation_closure::{
    MutationColumns, MutationStatementKind, MutationUnavailableReason,
};
use oraclemcp_guard::{
    CatalogObjectKind, Purity, ResolvedIdentity, ResolvedObject, RoutineEffect, RoutineIdentifier,
    RoutineRef, SideEffectOracle,
};
use plsql_catalog::{
    CatalogCapabilities, CatalogRowSet, CatalogSnapshotBuilder, CatalogSource, CatalogSourceKind,
};
use plsql_core::{AnalysisProfile, CompletenessPosture, FileId, SymbolInterner};
use plsql_parser::{ParseOptions, TokenKind, parse_with_backend};
use plsql_parser_antlr::Antlr4RustBackend;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod package_spec;
pub(crate) use package_spec::{bodyless_package, revalidate_bodyless_package};

/// Prove dictionary-sourced scalar SQL with its Oracle bindings and analyze
/// stored routine calls with the PL/SQL engine. Incomplete evidence is Unknown.
pub struct EngineMutationEffects;

type Unknown = MutationUnavailableReason;

fn digest(bytes: &[u8]) -> String {
    let mut value = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(&mut value, "{byte:02x}").expect("writing to String cannot fail");
    }
    value
}

fn encoded<T: Serialize>(value: &T) -> Vec<u8> {
    serde_json::to_vec(value).expect("mutation proof contains serializable values")
}

fn source_fingerprint(
    material: impl Serialize,
    columns: &plsql_engine::SqlColumnEvidence,
    bodyless_specs: &[MutationRoutineSource],
) -> String {
    if !bodyless_specs.is_empty() {
        digest(&encoded(&(
            "source-dependency-specs/v1",
            material,
            columns,
            bodyless_specs,
        )))
    } else if columns.relations.is_empty() {
        digest(&encoded(&material))
    } else {
        digest(&encoded(&("sql-column-binding/v1", material, columns)))
    }
}

fn required<'a>(row: &'a OracleRow, name: &str) -> Result<&'a str, Unknown> {
    row.text(name)
        .filter(|text| !text.is_empty())
        .ok_or(Unknown::CatalogIncomplete)
}

fn simple(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.as_bytes()[0].is_ascii_uppercase()
        && name.bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || b"_$#".contains(&byte)
        })
}

fn header_identifier(text: &str) -> String {
    if let Some(quoted) = text
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
    {
        quoted.replace("\"\"", "\"")
    } else {
        text.to_ascii_uppercase()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Dependency {
    from_owner: String,
    from_name: String,
    from_type: String,
    owner: String,
    name: String,
    object_type: String,
    object_id: u64,
    last_ddl_time: String,
    dependency_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    synonym_chain: Vec<(String, String, i64)>,
}

struct Sources {
    root: MutationRoutineSource,
    members: Vec<MutationRoutineSource>,
    dependencies: Vec<Dependency>,
    sql_columns: plsql_engine::SqlColumnEvidence,
    bodyless_specs: Vec<MutationRoutineSource>,
    synthetic: bool,
}

/// Read only column sets for exact local table/view identities. Missing rows,
/// malformed metadata and read failures provide no binding for that relation.
pub(crate) async fn sql_column_evidence(
    cx: &Cx,
    conn: &dyn OracleConnection,
    default_owner: Option<&str>,
    relations: BTreeSet<(String, String)>,
) -> plsql_engine::SqlColumnEvidence {
    let mut evidence = plsql_engine::SqlColumnEvidence {
        default_owner: default_owner.map(str::to_owned),
        ..Default::default()
    };
    if relations.len() > MAX_MUTATION_SCOPES {
        return evidence;
    }
    let mut budget = MAX_MUTATION_TOTAL_ROWS;
    for (owner, name) in relations {
        let Ok(rows) = run_catalog_query(
            cx,
            conn,
            CatalogQueryId::EffectRelationColumns,
            &[owner.as_str().into(), name.as_str().into(), 4097_i64.into()],
        )
        .await
        else {
            continue;
        };
        let Some(remaining) = budget.checked_sub(rows.len()) else {
            break;
        };
        budget = remaining;
        if let Some(columns) = relation_columns(&owner, &name, &rows) {
            evidence
                .relations
                .entry(owner)
                .or_default()
                .insert(name, columns);
        }
    }
    evidence
}

fn relation_columns(
    owner: &str,
    table: &str,
    rows: &[OracleRow],
) -> Option<plsql_engine::SqlRelationColumns> {
    if rows.is_empty() || rows.len() > 4096 {
        return None;
    }
    let mut columns = plsql_engine::SqlRelationColumns::default();
    for row in rows {
        if row.text("OWNER") != Some(owner) || row.text("TABLE_NAME") != Some(table) {
            return None;
        }
        let name = row
            .text("COLUMN_NAME")
            .filter(|name| !name.is_empty() && name.len() <= 128)?;
        if columns.visible.contains(name) || columns.invisible.contains(name) {
            return None;
        }
        let id = row.cell("COLUMN_ID")?;
        if !id.oracle_type.eq_ignore_ascii_case("NUMBER") {
            return None;
        }
        if id.text().is_none() {
            columns.invisible.insert(name.into());
        } else if row.parse_i64("COLUMN_ID")? > 0 {
            columns.visible.insert(name.into());
        } else {
            return None;
        }
    }
    Some(columns)
}

struct SourceLiteral {
    unit: usize,
    offset: u32,
    sql: String,
}

struct AnalyzedRoutine {
    run: plsql_engine::AnalysisRun,
    closure: plsql_engine::InvocationClosureV1,
    literals: Vec<SourceLiteral>,
}

async fn dependencies(
    cx: &Cx,
    conn: &dyn OracleConnection,
    owner: &str,
    name: &str,
    kind: &str,
    dba: bool,
) -> Result<Vec<Dependency>, Unknown> {
    let rows = run_catalog_query(
        cx,
        conn,
        if dba {
            CatalogQueryId::EffectDependencyDependencies
        } else {
            CatalogQueryId::ClosureDependencies
        },
        &[owner.into(), name.into(), kind.into(), 513_i64.into()],
    )
    .await
    .map_err(|_| Unknown::CatalogUnreadable)?;
    if rows.len() >= 513 {
        return Err(Unknown::RowCapExhausted);
    }
    let mut result = Vec::with_capacity(rows.len());
    for mut row in rows {
        oraclemcp_db::mutation_closure::complete_effect_dependency_identity(cx, conn, &mut row)
            .await?;
        let row = &row;
        if required(row, "TARGET_STATUS")? != "VALID" {
            return Err(Unknown::SourceUnavailable);
        }
        result.push(Dependency {
            from_owner: owner.into(),
            from_name: name.into(),
            from_type: kind.into(),
            owner: required(row, "REFERENCED_OWNER")?.into(),
            name: required(row, "REFERENCED_NAME")?.into(),
            object_type: required(row, "REFERENCED_TYPE")?.into(),
            object_id: row
                .parse_i64("TARGET_OBJECT_ID")
                .and_then(|id| u64::try_from(id).ok())
                .filter(|id| *id != 0)
                .ok_or(Unknown::CatalogIncomplete)?,
            last_ddl_time: required(row, "TARGET_LAST_DDL_TIME")?.into(),
            dependency_type: required(row, "DEPENDENCY_TYPE")?.into(),
            synonym_chain: Vec::new(),
        });
    }
    Ok(result)
}

fn expression_source(source: &MutationRoutineSource) -> Result<MutationRoutineSource, Unknown> {
    let mut parameters = Vec::new();
    for (name, kind) in &source.expression_columns {
        if !simple(name) {
            return Err(Unknown::UnsupportedMechanism);
        }
        let kind = match kind.as_str() {
            "NUMBER" | "FLOAT" | "BINARY_FLOAT" | "BINARY_DOUBLE" | "VARCHAR2" | "NVARCHAR2"
            | "CHAR" | "NCHAR" | "DATE" | "CLOB" | "NCLOB" | "RAW" => kind.as_str(),
            kind if kind.starts_with("TIMESTAMP") => "TIMESTAMP",
            _ => return Err(Unknown::UnsupportedMechanism),
        };
        parameters.push(format!("\"{name}\" {kind}"));
    }
    let name = format!(
        "OMCP_MUT_{}",
        source.source_sha256[..20].to_ascii_uppercase()
    );
    if source.name == name {
        return Err(Unknown::IdentityMismatch);
    }
    let parameters = if parameters.is_empty() {
        String::new()
    } else {
        format!("({})", parameters.join(", "))
    };
    let text = format!(
        "FUNCTION {name}{parameters} RETURN NUMBER AUTHID DEFINER IS BEGIN RETURN ({}); END;\n",
        source.source
    );
    let mut root = source.clone();
    root.name = name;
    root.member = None;
    root.subprogram_id = Some(1);
    root.object_type = "FUNCTION".into();
    root.expression_storage_type = None;
    root.source_sha256 = digest(text.as_bytes());
    root.source = text;
    Ok(root)
}

async fn load_sources(
    cx: &Cx,
    conn: &dyn OracleConnection,
    input: &MutationRoutineSource,
) -> Result<Sources, Unknown> {
    crate::plsql_tools::validate_engine_source(&input.source)
        .map_err(|_| Unknown::SourceUnavailable)?;
    if !simple(&input.owner)
        || !simple(&input.name)
        || digest(input.source.as_bytes()) != input.source_sha256
    {
        return Err(Unknown::EffectSourceMismatch);
    }
    let synthetic = input.object_type == "EXPRESSION";
    let mut table_dependencies = if synthetic && stored_expression::table_scalar(input).is_some() {
        Some(dependencies(cx, conn, &input.owner, &input.name, "TABLE", false).await?)
    } else {
        None
    };
    let root = if table_dependencies.as_ref().is_some_and(Vec::is_empty) {
        // These SQL expressions are bound against the stored table columns
        // below. Unrelated JSON or VECTOR columns need no PL/SQL parameters.
        input.clone()
    } else if synthetic {
        expression_source(input)?
    } else {
        let mut fresh = read_pinned_mutation_routine_source(
            cx,
            conn,
            &input.owner,
            &input.name,
            &input.object_type,
            input.member.as_deref(),
            input.subprogram_id,
        )
        .await?;
        fresh.use_context = input.use_context;
        if fresh != *input {
            return Err(Unknown::EffectSourceMismatch);
        }
        fresh
    };
    let mut members = vec![root.clone()];
    let mut queue = VecDeque::from([(
        input.owner.clone(),
        input.name.clone(),
        if synthetic {
            match input.expression_storage_type.as_deref() {
                Some("TABLE") => "TABLE".into(),
                Some("INDEX") => "INDEX".into(),
                _ => return Err(Unknown::InvalidInput),
            }
        } else {
            input.object_type.clone()
        },
        false,
    )]);
    let mut visited = BTreeSet::new();
    let mut loaded = BTreeSet::from([(
        root.owner.clone(),
        root.name.clone(),
        root.object_type.clone(),
    )]);
    let mut captured = Vec::new();
    let mut bodyless_specs = Vec::new();
    let mut bytes = root.source.len();
    let mut rows = input.source_line_count;
    while let Some((owner, name, kind, dba)) = queue.pop_front() {
        if !visited.insert((owner.clone(), name.clone(), kind.clone())) {
            continue;
        }
        if visited.len() > MAX_MUTATION_SCOPES {
            return Err(Unknown::ClosureCapExhausted);
        }
        if kind == "PACKAGE BODY" && loaded.insert((owner.clone(), name.clone(), "PACKAGE".into()))
        {
            let specification = if dba {
                oraclemcp_db::mutation_closure::read_dba_effect_package_source(
                    cx, conn, &owner, &name, false,
                )
                .await?
            } else {
                read_mutation_routine_source(cx, conn, &owner, &name, "PACKAGE", None).await?
            };
            bytes = bytes.saturating_add(specification.source.len());
            rows = rows.saturating_add(specification.source_line_count);
            if bytes > MAX_MUTATION_SOURCE_BYTES || rows > 16_384 {
                return Err(Unknown::ClosureCapExhausted);
            }
            queue.push_back((owner.clone(), name.clone(), "PACKAGE".into(), dba));
            members.push(specification);
        }
        // The first queued object is the table already checked for a scalar binding.
        let current = match table_dependencies.take() {
            Some(dependencies) => dependencies,
            None => dependencies(cx, conn, &owner, &name, &kind, dba).await?,
        };
        rows = rows.saturating_add(current.len());
        if rows > 16_384 {
            return Err(Unknown::ClosureCapExhausted);
        }
        // Only a separate, validated TABLE row from this very unit (including
        // spec vs body) can vouch for a synonym's physical effect target.
        let mut direct_tables = BTreeMap::new();
        if current.iter().any(|dep| dep.object_type == "SYNONYM") {
            if input.use_context != MutationRoutineUse::CustomToolCall {
                return Err(Unknown::UnsupportedMechanism);
            }
            for table in current.iter().filter(|dep| dep.object_type == "TABLE") {
                direct_tables
                    .entry((table.owner.clone(), table.name.clone()))
                    .and_modify(|id| *id = None)
                    .or_insert(Some(table.object_id));
            }
        }
        for mut dependency in current {
            if !simple(&dependency.owner) || !simple(&dependency.name) {
                return Err(Unknown::UnsupportedMechanism);
            }
            if synthetic && dependency.owner == root.owner && dependency.name == root.name {
                return Err(Unknown::IdentityMismatch);
            }
            let source_kind = match dependency.object_type.as_str() {
                "FUNCTION" => Some("FUNCTION"),
                "PROCEDURE" => Some("PROCEDURE"),
                "PACKAGE"
                    if dependency.owner == "SYS"
                        && (matches!(dependency.name.as_str(), "STANDARD" | "DBMS_STANDARD")
                            || input.use_context == MutationRoutineUse::CustomToolCall
                                && dependency.name == "DBMS_OUTPUT") =>
                {
                    // The engine models only the exact, qualified output
                    // producers as session effects. Other members/shadowing
                    // remain Unknown. Keep this dictionary identity and DDL
                    // time in captured dependencies; a wrapped SYS body is
                    // not substituted for that reviewed primitive contract.
                    None
                }
                "PACKAGE" | "PACKAGE BODY" => Some("PACKAGE BODY"),
                "TABLE" | "VIEW" | "SEQUENCE" => None,
                "SYNONYM" => {
                    let chain = oraclemcp_db::catalog_facts::private_table_synonym_chain(
                        cx,
                        conn,
                        &dependency.owner,
                        &dependency.name,
                        dependency.object_id,
                    )
                    .await
                    .map_err(|_| Unknown::CatalogIncomplete)?;
                    let (owner, name, id) = chain.last().ok_or(Unknown::CatalogIncomplete)?;
                    let id = u64::try_from(*id).map_err(|_| Unknown::CatalogIncomplete)?;
                    if direct_tables.get(&(owner.clone(), name.clone())) != Some(&Some(id)) {
                        return Err(Unknown::IdentityMismatch);
                    }
                    rows += chain.len();
                    if rows > MAX_MUTATION_TOTAL_ROWS {
                        return Err(Unknown::ClosureCapExhausted);
                    }
                    dependency.synonym_chain = chain;
                    None
                }
                _ => return Err(Unknown::UnsupportedMechanism),
            };
            if let Some(kind) = source_kind
                && loaded.insert((
                    dependency.owner.clone(),
                    dependency.name.clone(),
                    kind.to_owned(),
                ))
            {
                let visible = read_mutation_routine_source(
                    cx,
                    conn,
                    &dependency.owner,
                    &dependency.name,
                    kind,
                    None,
                )
                .await;
                let mut dba_source = false;
                let source = match visible {
                    Ok(source) => source,
                    Err(Unknown::SourceUnavailable | Unknown::CatalogIncomplete)
                        if kind == "PACKAGE BODY" && dependency.object_type == "PACKAGE" =>
                    {
                        if let Some(spec) = bodyless_package(
                            cx,
                            conn,
                            &dependency.owner,
                            &dependency.name,
                            dependency.object_id,
                            &dependency.last_ddl_time,
                        )
                        .await?
                        {
                            rows = rows.saturating_add(spec.source_line_count);
                            bytes = bytes.saturating_add(spec.source.len());
                            if bytes > MAX_MUTATION_SOURCE_BYTES
                                || rows > 16_384
                                || bodyless_specs.len() >= MAX_MUTATION_SCOPES
                            {
                                return Err(Unknown::ClosureCapExhausted);
                            }
                            bodyless_specs.push(spec);
                            captured.push(dependency);
                            continue;
                        }
                        dba_source = true;
                        oraclemcp_db::mutation_closure::read_dba_effect_package_source(
                            cx,
                            conn,
                            &dependency.owner,
                            &dependency.name,
                            true,
                        )
                        .await?
                    }
                    Err(reason) => return Err(reason),
                };
                bytes = bytes.saturating_add(source.source.len());
                rows = rows.saturating_add(source.source_line_count);
                if bytes > MAX_MUTATION_SOURCE_BYTES || rows > 16_384 {
                    return Err(Unknown::ClosureCapExhausted);
                }
                queue.push_back((
                    dependency.owner.clone(),
                    dependency.name.clone(),
                    kind.to_owned(),
                    dba_source,
                ));
                members.push(source);
            }
            captured.push(dependency);
        }
    }
    members.sort_by_key(|source| {
        (
            source.owner.clone(),
            source.name.clone(),
            source.object_type.clone(),
        )
    });
    captured.sort_by_key(encoded);
    bodyless_specs.sort_by_key(|spec| (spec.owner.clone(), spec.name.clone()));
    let default_owner = members
        .iter()
        .all(|member| member.owner == root.owner)
        .then_some(root.owner.as_str());
    let relations = captured
        .iter()
        .filter(|dep| matches!(dep.object_type.as_str(), "TABLE" | "VIEW"))
        .map(|dep| (dep.owner.clone(), dep.name.clone()))
        .collect();
    let sql_columns = sql_column_evidence(cx, conn, default_owner, relations).await;
    Ok(Sources {
        root,
        members,
        dependencies: captured,
        sql_columns,
        bodyless_specs,
        synthetic,
    })
}

fn qualified_source(source: &MutationRoutineSource) -> Result<String, Unknown> {
    qualified_source_with_literals(source, None).map(|(text, _)| text)
}

fn qualified_source_with_literals(
    source: &MutationRoutineSource,
    ordinal: Option<usize>,
) -> Result<(String, Vec<SourceLiteral>), Unknown> {
    if !simple(&source.owner)
        || !simple(&source.name)
        || !matches!(
            source.object_type.as_str(),
            "FUNCTION" | "PROCEDURE" | "TRIGGER" | "PACKAGE" | "PACKAGE BODY"
        )
    {
        return Err(Unknown::UnsupportedMechanism);
    }
    crate::plsql_tools::validate_engine_source(&source.source)
        .map_err(|_| Unknown::SourceUnavailable)?;
    let text = format!("CREATE OR REPLACE {}", source.source);
    crate::plsql_tools::validate_engine_source(&text).map_err(|_| Unknown::SourceUnavailable)?;
    let parsed = parse_with_backend(
        &text,
        FileId::new(1),
        &Antlr4RustBackend::new(),
        &ParseOptions::default(),
    );
    if !parsed.is_clean() || parsed.was_recovered() {
        return Err(Unknown::SourceUnavailable);
    }
    let tokens = &parsed.cst.token_tape.tokens;
    if tokens.iter().any(|token| {
        token.kind != TokenKind::StringLiteral
            && (token.text.contains('@')
                || token.text.contains("$$")
                || token.text.eq_ignore_ascii_case("$IF"))
    }) {
        return Err(Unknown::UnsupportedMechanism);
    }
    let header: Vec<_> = ["CREATE", "OR", "REPLACE"]
        .into_iter()
        .chain(source.object_type.split_ascii_whitespace())
        .collect();
    if tokens.len() <= header.len()
        || !tokens
            .iter()
            .take(header.len())
            .map(|token| token.text.to_ascii_uppercase())
            .eq(header.into_iter().map(str::to_owned))
    {
        return Err(Unknown::IdentityMismatch);
    }
    let cursor = 3 + source.object_type.split_ascii_whitespace().count();
    let first = tokens.get(cursor).ok_or(Unknown::SourceUnavailable)?;
    let last = if tokens
        .get(cursor + 1)
        .is_some_and(|token| token.kind == TokenKind::Dot)
    {
        if header_identifier(&first.text) != source.owner {
            return Err(Unknown::IdentityMismatch);
        }
        tokens.get(cursor + 2).ok_or(Unknown::SourceUnavailable)?
    } else {
        first
    };
    if header_identifier(&last.text) != source.name {
        return Err(Unknown::IdentityMismatch);
    }
    let mut interner = SymbolInterner::new();
    let lowered = plsql_ir::lower_top_level(&parsed.ast, &mut interner);
    let [declaration] = lowered.declarations.as_slice() else {
        return Err(Unknown::SourceUnavailable);
    };
    let correct_kind = match source.object_type.as_str() {
        "FUNCTION" => matches!(declaration, plsql_ir::Declaration::Function(_)),
        "PROCEDURE" => matches!(declaration, plsql_ir::Declaration::Procedure(_)),
        "TRIGGER" => matches!(declaration, plsql_ir::Declaration::Trigger(_)),
        "PACKAGE" | "PACKAGE BODY" => matches!(declaration, plsql_ir::Declaration::Package(_)),
        _ => false,
    };
    if !correct_kind {
        return Err(Unknown::SourceUnavailable);
    }
    let end = declaration.common().span.end.offset;
    if tokens
        .iter()
        .any(|token| token.span.start.offset >= end && token.text != ";" && token.text != "/")
    {
        return Err(Unknown::SourceUnavailable);
    }
    let start = usize::try_from(first.span.start.offset).map_err(|_| Unknown::SourceUnavailable)?;
    let end = usize::try_from(last.span.end.offset).map_err(|_| Unknown::SourceUnavailable)?;
    if text.get(start..end).is_none() {
        return Err(Unknown::SourceUnavailable);
    }
    let literals = ordinal
        .map(|ordinal| source_literals(&parsed, ordinal))
        .transpose()?
        .unwrap_or_default();
    let mut qualified = text;
    qualified.replace_range(
        start..end,
        &format!("\"{}\".\"{}\"", source.owner, source.name),
    );
    crate::plsql_tools::validate_engine_source(&qualified)
        .map_err(|_| Unknown::SourceUnavailable)?;
    Ok((qualified, literals))
}

fn catalog(sources: &Sources) -> Result<plsql_catalog::CatalogSnapshot, Unknown> {
    let mut builder = CatalogSnapshotBuilder::new(
        AnalysisProfile::default(),
        CatalogCapabilities::default(),
        CatalogSource {
            kind: CatalogSourceKind::LiveConnection,
            description: Some("hash-bound mutation callback closure".into()),
            ..Default::default()
        },
        chrono::Utc::now(),
    );
    for (owner, name, kind) in sources
        .members
        .iter()
        .map(|source| (&source.owner, &source.name, &source.object_type))
        .chain(
            sources
                .dependencies
                .iter()
                .map(|dependency| (&dependency.owner, &dependency.name, &dependency.object_type)),
        )
    {
        let mut row = plsql_catalog::OracleRow::default();
        for (column, value) in [
            ("OWNER", owner.as_str()),
            ("OBJECT_NAME", name.as_str()),
            ("OBJECT_TYPE", kind.as_str()),
            ("STATUS", "VALID"),
        ] {
            row.insert(column, "VARCHAR2", Some(value.to_owned()));
        }
        builder
            .apply_row(CatalogRowSet::Objects, &row)
            .map_err(|_| Unknown::CatalogIncomplete)?;
    }
    for dependency in &sources.dependencies {
        let mut row = plsql_catalog::OracleRow::default();
        for (column, value) in [
            ("OWNER", dependency.from_owner.as_str()),
            ("NAME", dependency.from_name.as_str()),
            ("TYPE", dependency.from_type.as_str()),
            ("REFERENCED_OWNER", dependency.owner.as_str()),
            ("REFERENCED_NAME", dependency.name.as_str()),
            ("REFERENCED_TYPE", dependency.object_type.as_str()),
            ("DEPENDENCY_TYPE", dependency.dependency_type.as_str()),
        ] {
            row.insert(column, "VARCHAR2", Some(value.to_owned()));
        }
        builder
            .apply_row(CatalogRowSet::Dependencies, &row)
            .map_err(|_| Unknown::CatalogIncomplete)?;
        let mut alias = (&dependency.owner, &dependency.name);
        for (owner, name, _) in &dependency.synonym_chain {
            let mut row = plsql_catalog::OracleRow::default();
            for (column, value) in [
                ("OWNER", alias.0),
                ("SYNONYM_NAME", alias.1),
                ("TABLE_OWNER", owner),
                ("TABLE_NAME", name),
            ] {
                row.insert(column, "VARCHAR2", Some(value.clone()));
            }
            builder
                .apply_row(CatalogRowSet::Synonyms, &row)
                .map_err(|_| Unknown::CatalogIncomplete)?;
            alias = (owner, name);
        }
    }
    builder.finish().map_err(|_| Unknown::CatalogIncomplete)
}

fn routine(source: &MutationRoutineSource) -> RoutineRef {
    RoutineRef {
        schema: Some(RoutineIdentifier::new(&source.owner, true)),
        package: source
            .member
            .as_ref()
            .map(|_| RoutineIdentifier::new(&source.name, true)),
        member: RoutineIdentifier::new(source.member.as_deref().unwrap_or(&source.name), true),
        overload: source.subprogram_id,
    }
}

fn qualified_id(source: &MutationRoutineSource) -> String {
    match &source.member {
        Some(member) => format!("{}.{}.{member}", source.owner, source.name),
        None => format!("{}.{}", source.owner, source.name),
    }
}

fn constant_policy_returns(
    source: &str,
    statements: &[plsql_ir::Statement],
) -> Result<usize, Unknown> {
    use plsql_ir::Statement;
    let mut returns = 0;
    for statement in statements {
        match statement {
            Statement::Return { value_text } => {
                let text = value_text
                    .as_deref()
                    .map(str::trim)
                    .ok_or(Unknown::EffectProofUnavailable)?;
                if !text.eq_ignore_ascii_case("NULL") && !matches!(text, "'1=1'" | "'1 = 1'") {
                    // Other predicates need their own SQL/name/effect proof;
                    // a pure PL/SQL string builder does not supply that proof.
                    return Err(Unknown::EffectProofUnavailable);
                }
                returns += 1;
            }
            Statement::If { .. }
            | Statement::BareLoop { .. }
            | Statement::ForLoop { .. }
            | Statement::WhileLoop { .. }
            | Statement::NestedBlock { .. }
            | Statement::ValueBinding { .. }
            | Statement::LocalTypeBinding { .. }
            | Statement::ValueScopeStart { .. }
            | Statement::ValueScopeEnd
            | Statement::Null
            | Statement::Assignment { .. }
            | Statement::Raise { .. }
            | Statement::Exit { .. }
            | Statement::ExecuteImmediate { .. }
            | Statement::Sql { .. }
            | Statement::OpenCursor { .. }
            | Statement::TransactionControl { .. }
            | Statement::Unrecognized { .. } => {}
        }
    }
    let parsed = parse_with_backend(
        source,
        FileId::new(1),
        &Antlr4RustBackend::new(),
        &ParseOptions::default(),
    );
    if !parsed.is_clean() || parsed.was_recovered() {
        return Err(Unknown::EffectProofUnavailable);
    }
    let keywords = parsed
        .cst
        .token_tape
        .tokens
        .iter()
        .filter(|token| {
            !matches!(
                token.kind,
                TokenKind::StringLiteral | TokenKind::QuotedIdentifier
            ) && token.text.eq_ignore_ascii_case("RETURN")
        })
        .count();
    // One RETURN belongs to the function result type. Any other keyword must
    // have a top-level IR Return with an admitted constant predicate. Extra
    // declarations, nested bodies and exception handlers fail closed.
    if returns == 0 || keywords != returns + 1 {
        return Err(Unknown::EffectProofUnavailable);
    }
    Ok(returns)
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PackageProofFailure {
    Unavailable(Unknown),
    RefusedEffect(RoutineEffect),
    MixedDmlDdl,
    UnresolvedOverload,
    AmbiguousOverload,
}

impl From<Unknown> for PackageProofFailure {
    fn from(reason: Unknown) -> Self {
        Self::Unavailable(reason)
    }
}

impl PackageProofFailure {
    fn uncertainty(&self) -> Unknown {
        match self {
            Self::Unavailable(reason) => *reason,
            Self::RefusedEffect(RoutineEffect::Admin) => Unknown::UnsupportedMechanism,
            _ => Unknown::EffectProofUnavailable,
        }
    }

    pub(crate) fn reason(&self) -> oraclemcp_core::doctor::CustomToolReason {
        use oraclemcp_core::doctor::CustomToolReason as R;
        match self {
            Self::Unavailable(_) => R::ClosureUnproven,
            Self::RefusedEffect(effect) => R::RefusedEffect { effect: *effect },
            Self::MixedDmlDdl => R::MixedDmlDdl,
            Self::UnresolvedOverload => R::UnresolvedOverload,
            Self::AmbiguousOverload => R::AmbiguousOverload,
        }
    }
}

fn analyze(
    sources: &Sources,
) -> Result<(plsql_engine::AnalysisRun, plsql_engine::InvocationClosureV1), Unknown> {
    let analysis = analyze_for_call(sources, None).map_err(|error| error.uncertainty())?;
    Ok((analysis.run, analysis.closure))
}

fn analyze_for_call(
    sources: &Sources,
    arguments: Option<&[oraclemcp_core::PackageArgDef]>,
) -> Result<AnalyzedRoutine, PackageProofFailure> {
    crate::plsql_tools::on_engine_stack(|| analyze_for_call_on_stack(sources, arguments))
        .map_err(|_| Unknown::EffectProofUnavailable)?
}

fn run_engine(
    sources: &Sources,
    with_literals: bool,
) -> Result<(plsql_engine::AnalysisRun, Vec<SourceLiteral>), Unknown> {
    let project = tempfile::tempdir().map_err(|_| Unknown::EffectProofUnavailable)?;
    let mut literals = Vec::new();
    for (index, source) in sources.members.iter().enumerate() {
        let (text, mut unit_literals) =
            qualified_source_with_literals(source, with_literals.then_some(index))?;
        literals.append(&mut unit_literals);
        std::fs::write(project.path().join(format!("unit_{index}.sql")), text)
            .map_err(|_| Unknown::EffectProofUnavailable)?;
    }
    let snapshot = project.path().join("catalog.json");
    plsql_catalog::export_snapshot_to_json(&catalog(sources)?, &snapshot)
        .map_err(|_| Unknown::EffectProofUnavailable)?;
    let run = plsql_engine::analyze_project(plsql_engine::AnalysisRequest {
        project_root: project.path().to_owned(),
        catalog_source: plsql_engine::CatalogSourceConfig::Snapshot(snapshot),
        sql_columns: sources.sql_columns.clone(),
        cache: plsql_engine::CacheConfig {
            enabled: false,
            ..Default::default()
        },
        ..Default::default()
    })
    .map_err(|_| Unknown::EffectProofUnavailable)?;
    if run.completeness.posture != CompletenessPosture::Clean
        || run.catalog.is_none()
        || !run.completeness.catalog_available
    {
        tracing::debug!(posture = ?run.completeness.posture, catalog = run.completeness.catalog_available, "routine engine analysis is incomplete");
        return Err(Unknown::EffectProofUnavailable);
    }
    Ok((run, literals))
}

fn invocation_closure(
    run: &plsql_engine::AnalysisRun,
    unit: &plsql_engine::effects::EffectUnit,
    every_argument: bool,
) -> plsql_engine::InvocationClosureV1 {
    run.invocation_index
        .closure(&plsql_engine::InvocationShapeV1 {
            routine_id: unit.id.clone(),
            named_arguments: unit
                .params
                .iter()
                .filter(|param| every_argument || !param.has_default)
                .map(|param| param.name.clone())
                .collect(),
            ..Default::default()
        })
}

fn analyze_for_call_on_stack(
    sources: &Sources,
    arguments: Option<&[oraclemcp_core::PackageArgDef]>,
) -> Result<AnalyzedRoutine, PackageProofFailure> {
    let (run, literals) = run_engine(sources, arguments.is_some())?;
    let id = qualified_id(&sources.root);
    // InvocationIndex package units use PACKAGE.MEMBER, unlike standalone
    // routines' schema-qualified ids. Bind that namespace only when the whole
    // loaded code closure belongs to one exact dictionary owner. Cross-owner
    // collisions cannot be disambiguated by this producer and remain Unknown.
    let package_id = if arguments.is_some() {
        if sources
            .members
            .iter()
            .any(|member| member.owner != sources.root.owner)
        {
            return Err(Unknown::IdentityMismatch.into());
        }
        let member = sources
            .root
            .member
            .as_deref()
            .ok_or(Unknown::IdentityMismatch)?;
        let package = run
            .invocation_index
            .packages
            .get(&sources.root.name)
            .ok_or(Unknown::EffectProofUnavailable)?;
        if !package.has_spec || !package.has_body || !package.complete {
            return Err(Unknown::EffectProofUnavailable.into());
        }
        Some(format!("{}.{member}", sources.root.name))
    } else {
        None
    };
    let units: Vec<_> = run
        .invocation_index
        .units
        .values()
        .filter(|unit| {
            unit.id
                .split_once('#')
                .map_or(unit.id.as_str(), |(base, _)| base)
                == package_id.as_deref().unwrap_or(&id)
        })
        .collect();
    let selected: Vec<_> = units
        .into_iter()
        .filter(|unit| {
            arguments.is_none_or(|args| {
                let supplied: Vec<_> = args
                    .iter()
                    .filter(|arg| arg.direction != oraclemcp_core::PackageArgDirection::Return)
                    .collect();
                supplied.len() == unit.params.len()
                    && supplied.iter().zip(&unit.params).all(|(arg, param)| {
                        arg.oracle_name.as_deref() == Some(param.name.as_str())
                            && package_parameter_type_matches(
                                arg.oracle_type,
                                param.type_text.as_deref(),
                            )
                    })
            })
        })
        .collect();
    let [unit] = selected.as_slice() else {
        tracing::debug!(root = id, candidates = selected.len(), units = ?run.invocation_index.units.iter().map(|(id, unit)| (id, unit.params.iter().map(|param| (&param.name, &param.type_text)).collect::<Vec<_>>())).collect::<Vec<_>>(), "routine invocation signature is not unique");
        return Err(if selected.is_empty() {
            PackageProofFailure::UnresolvedOverload
        } else {
            PackageProofFailure::AmbiguousOverload
        });
    };
    let closure = invocation_closure(&run, unit, arguments.is_some());
    if !closure.clean || !closure.unknown_reasons.is_empty() || !closure.units.contains(&unit.id) {
        if arguments.is_some() {
            // Incomplete evidence can only refine a refusal. It never grants activation.
            let effects = crate::plsql_tools::map_engine_effects(&closure.effects);
            if let Err(failure @ PackageProofFailure::RefusedEffect(_)) =
                package_effects_level(&effects)
            {
                return Err(failure);
            }
        }
        tracing::debug!(clean = closure.clean, reasons = ?closure.unknown_reasons, "routine invocation closure is incomplete");
        return Err(Unknown::EffectProofUnavailable.into());
    }
    check_neutral_names(sources, &unit.id, arguments.is_some(), &closure)?;
    if sources.root.use_context == MutationRoutineUse::VpdPolicy
        && constant_policy_returns(&qualified_source(&sources.root)?, &unit.statements)? == 0
    {
        return Err(Unknown::EffectProofUnavailable.into());
    }
    Ok(AnalyzedRoutine {
        run,
        closure,
        literals,
    })
}

const NEUTRAL_NAME: &str = "OMCPFN";

/// Each function's name with the neutral one that replaces it.
type NeutralNames = BTreeMap<String, String>;

/// The same sources with every function renamed, and each name with its
/// replacement. `None` when nothing but the invoked routine is a function.
fn neutral_names(sources: &Sources) -> Result<Option<(Sources, NeutralNames)>, Unknown> {
    let mut units = Vec::new();
    let mut functions = BTreeSet::new();
    for source in &sources.members {
        let text = format!("CREATE OR REPLACE {}", source.source);
        let tokens = parse_with_backend(
            &text,
            FileId::new(1),
            &Antlr4RustBackend::new(),
            &ParseOptions::default(),
        )
        .cst
        .token_tape
        .tokens;
        for (at, token) in tokens.iter().enumerate() {
            if token.text.to_ascii_uppercase().contains(NEUTRAL_NAME) {
                return Err(Unknown::EffectProofUnavailable);
            }
            if token.text.eq_ignore_ascii_case("FUNCTION") {
                let qualified = tokens.get(at + 2).is_some_and(|t| t.kind == TokenKind::Dot);
                let name = tokens
                    .get(at + if qualified { 3 } else { 1 })
                    .ok_or(Unknown::SourceUnavailable)?;
                functions.insert(header_identifier(&name.text));
            }
        }
        units.push((text, tokens));
    }
    let only_the_root = sources.root.object_type == "FUNCTION" && sources.members.len() == 1;
    if functions.is_empty() || only_the_root && functions.len() == 1 {
        return Ok(None);
    }
    let names: NeutralNames = functions
        .into_iter()
        .enumerate()
        .map(|(index, name)| (name, format!("{NEUTRAL_NAME}{index:05}Z")))
        .collect();
    let owners: BTreeSet<_> = sources.members.iter().map(|m| m.owner.clone()).collect();
    // A dotted name is a function's only behind an owner, package or routine.
    // Behind anything else it is a column, a field or a collection method.
    let scopes: BTreeSet<_> = owners
        .iter()
        .chain(sources.members.iter().map(|member| &member.name))
        .chain(names.keys())
        .cloned()
        .collect();
    let rename = |name: &mut String| {
        if let Some(new) = names.get(name.as_str()) {
            name.clone_from(new);
        }
    };
    let rename_in = |owner: &str, name: &mut String| {
        if owners.contains(owner) {
            rename(name);
        }
    };

    let mut members = sources.members.clone();
    for (member, (mut text, tokens)) in members.iter_mut().zip(units) {
        let text_at = |at: Option<usize>| at.and_then(|at| tokens.get(at)).map(|t| t.text.as_str());
        for (at, token) in tokens.iter().enumerate().rev() {
            let Some(new) = names.get(&header_identifier(&token.text)) else {
                continue;
            };
            let before = |count: usize| text_at(at.checked_sub(count));
            let after = |count: usize| text_at(at.checked_add(count));
            let other_use = match before(1) {
                Some(":" | "%") => true,
                Some(".") => {
                    before(3) == Some(":")
                        || !before(2).is_some_and(|name| scopes.contains(&header_identifier(name)))
                }
                // Only an aggregate takes a bare star.
                _ => (after(1), after(2), after(3)) == (Some("("), Some("*"), Some(")")),
            };
            if token.kind == TokenKind::StringLiteral || other_use {
                continue;
            }
            let range = token.span.start.offset as usize..token.span.end.offset as usize;
            if text.get(range.clone()) != Some(token.text.as_str()) {
                return Err(Unknown::SourceUnavailable);
            }
            text.replace_range(range, new);
        }
        member.source = text
            .strip_prefix("CREATE OR REPLACE ")
            .ok_or(Unknown::SourceUnavailable)?
            .to_owned();
        rename(&mut member.name);
    }
    let mut root = sources.root.clone();
    rename(&mut root.name);
    root.member.iter_mut().for_each(rename);
    let mut dependencies = sources.dependencies.clone();
    for dependency in &mut dependencies {
        rename_in(&dependency.from_owner, &mut dependency.from_name);
        rename_in(&dependency.owner, &mut dependency.name);
        for (owner, name, _) in &mut dependency.synonym_chain {
            rename_in(owner, name);
        }
    }
    let mut sql_columns = sources.sql_columns.clone();
    for (owner, relations) in &mut sql_columns.relations {
        *relations = std::mem::take(relations)
            .into_iter()
            .map(|(mut name, mut columns)| {
                rename_in(owner, &mut name);
                for set in [&mut columns.visible, &mut columns.invisible] {
                    // `t.name` keeps the old name, a bare `name` has the new one.
                    let new: Vec<_> = set.iter().filter_map(|c| names.get(c).cloned()).collect();
                    set.extend(new);
                }
                (name, columns)
            })
            .collect();
    }
    let renamed = Sources {
        root,
        members,
        dependencies,
        sql_columns,
        bodyless_specs: sources.bodyless_specs.clone(),
        synthetic: sources.synthetic,
    };
    Ok(Some((renamed, names)))
}

/// The engine takes some words for syntax where Oracle calls a function of that
/// name, and then reports a clean closure without the function. A neutral name
/// must not change what the invocation reaches.
fn check_neutral_names(
    sources: &Sources,
    invoked: &str,
    every_argument: bool,
    closure: &plsql_engine::InvocationClosureV1,
) -> Result<(), Unknown> {
    let Some((sources, names)) = neutral_names(sources)? else {
        return Ok(());
    };
    let original = |id: &str| {
        names
            .iter()
            .fold(id.to_owned(), |id, (name, new)| id.replace(new, name))
    };
    let (run, _) = run_engine(&sources, false)?;
    let unit = run
        .invocation_index
        .units
        .values()
        .find(|unit| original(&unit.id) == invoked)
        .ok_or(Unknown::EffectProofUnavailable)?;
    let neutral = invocation_closure(&run, unit, every_argument);
    let new: Vec<_> = neutral
        .units
        .iter()
        .map(|id| original(id))
        .filter(|id| !closure.units.contains(id))
        .collect();
    if !neutral.clean
        || !neutral.unknown_reasons.is_empty()
        || !new.is_empty()
        || !neutral.effects.effects.is_subset(&closure.effects.effects)
    {
        tracing::debug!(?new, reasons = ?neutral.unknown_reasons, "routine invocation closure depends on a function's name");
        return Err(Unknown::EffectProofUnavailable);
    }
    Ok(())
}

fn package_parameter_type_matches(
    ty: oraclemcp_core::PackageOracleType,
    source: Option<&str>,
) -> bool {
    use oraclemcp_core::PackageOracleType as T;
    let Some(source) = source else {
        return false;
    };
    let source = source.trim().to_ascii_uppercase();
    match ty {
        T::Number => matches!(
            source.as_str(),
            "NUMBER" | "NUMERIC" | "DECIMAL" | "INTEGER" | "INT" | "SMALLINT"
        ),
        T::Varchar2 => source == "VARCHAR2",
        T::Nvarchar2 => source == "NVARCHAR2",
        T::Boolean => source == "BOOLEAN",
        T::BinaryFloat => source == "BINARY_FLOAT",
        T::BinaryDouble => source == "BINARY_DOUBLE",
        T::Date => source == "DATE",
        T::Timestamp => source == "TIMESTAMP",
        T::Raw => source == "RAW",
        T::RefCursor => source == "SYS_REFCURSOR",
    }
}

/// Complete source-backed proof for one catalog-pinned package member. This
/// consumer reuses the mutation source collector and engine invocation closure.
pub(crate) struct PackageCallEffects {
    pub(crate) proof: MutationRoutineProof,
    pub(crate) fact_key: oraclemcp_db::ClosureFactKey,
    pub(crate) catalog_closure: oraclemcp_db::RoutineClosure,
    pub(crate) literal_sql: Vec<String>,
    pub(crate) static_sql: Vec<String>,
}

impl EngineMutationEffects {
    pub(crate) async fn prove_package_call(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        source: &MutationRoutineSource,
        arguments: &[oraclemcp_core::PackageArgDef],
    ) -> Result<PackageCallEffects, PackageProofFailure> {
        let identity = read_closure_database_identity(cx, conn)
            .await
            .map_err(|_| Unknown::CatalogUnreadable)?;
        let sources = load_sources(cx, conn, source).await?;
        let AnalyzedRoutine {
            run,
            closure,
            literals,
        } = analyze_for_call(&sources, Some(arguments))?;
        let effects = crate::plsql_tools::map_engine_effects(&closure.effects);
        tracing::debug!(effects = ?effects, "package invocation effect proof");
        package_effects_level(&effects)?;
        let has = |wanted| effects.iter().any(|effect| effect == wanted);
        if has(RoutineEffect::ReadDb) || has(RoutineEffect::Dml) {
            prove_read_dependencies(cx, conn, &sources)
                .await
                .inspect_err(|reason| {
                    tracing::debug!(?reason, "package dependency proof unavailable");
                })?;
        }
        let mutations = mutations(&sources, &run, &closure)?;
        if has(RoutineEffect::Dml) && mutations.is_empty() {
            tracing::debug!(
                units = closure.units.len(),
                edges = run.dep_graph.edges.len(),
                "package DML has no attested mutation target"
            );
            return Err(Unknown::EffectProofUnavailable.into());
        }
        let mut literal_sql = Vec::new();
        let mut static_sql = Vec::new();
        for id in &closure.units {
            let unit = run
                .invocation_index
                .units
                .get(id)
                .ok_or(Unknown::EffectProofUnavailable)?;
            project_literal_sql(
                &unit.statements,
                &closure,
                &mut literal_sql,
                &mut static_sql,
            )?;
        }
        let literal_sql = source_ordered_literal_sql(&literals, literal_sql)?;
        if !has(RoutineEffect::Ddl)
            && literal_sql
                .iter()
                .any(|sql| check_package_query(sql).is_err())
        {
            return Err(Unknown::UnsupportedMechanism.into());
        }
        if has(RoutineEffect::Ddl) && literal_sql.is_empty() {
            return Err(Unknown::EffectProofUnavailable.into());
        }
        let current = load_sources(cx, conn, source).await?;
        if encoded(&sources.members) != encoded(&current.members)
            || sources.dependencies != current.dependencies
            || sources.sql_columns != current.sql_columns
            || sources.bodyless_specs != current.bodyless_specs
            || read_closure_database_identity(cx, conn)
                .await
                .map_err(|_| Unknown::CatalogUnreadable)?
                != identity
        {
            return Err(Unknown::EffectSourceMismatch.into());
        }
        let fingerprint = source_fingerprint(
            (
                "package-call-engine/v2-output",
                &identity,
                source,
                &sources.members,
                &sources.dependencies,
                &effects,
                &literal_sql,
                &static_sql,
                oraclemcp_guard::SYS_EFFECTS_TOML,
            ),
            &sources.sql_columns,
            &sources.bodyless_specs,
        );
        Ok(PackageCallEffects {
            catalog_closure: oraclemcp_db::RoutineClosure {
                root: routine(source),
                members: sources
                    .members
                    .iter()
                    .chain(&sources.bodyless_specs)
                    .map(|member| oraclemcp_db::ClosureMember {
                        routine: routine(member),
                        owner: member.owner.clone(),
                        object_name: member.name.clone(),
                        object_type: member.object_type.clone(),
                        source_types: vec![member.object_type.clone()],
                    })
                    .collect(),
                dml_targets: mutations
                    .iter()
                    .map(|m| oraclemcp_db::DmlTarget {
                        owner: m.target.owner.clone(),
                        table: m.target.name.clone(),
                    })
                    .collect(),
            },
            fact_key: oraclemcp_db::ClosureFactKey {
                dbid: identity.dbid,
                container: identity.container,
                edition: identity.edition,
                root: routine(source),
                fingerprint: fingerprint.clone(),
            },
            proof: MutationRoutineProof {
                use_context: source.use_context,
                source_sha256: source.source_sha256.clone(),
                closure_fingerprint: fingerprint,
                effects,
                mutations,
            },
            literal_sql,
            static_sql,
        })
    }
}

/// Accept SQL text from a package only as a query in which no routine hides
/// behind a name that the parser takes for a built-in one.
pub(crate) fn check_package_query(sql: &str) -> Result<(), String> {
    let plan = oraclemcp_guard::semantic_read_plan_checked(sql).map_err(|e| format!("{e:?}"))?;
    match plan.shadowed_calls.first() {
        Some(call) => Err(format!("{} can be a function", call.parts.join("."))),
        None => Ok(()),
    }
}

fn package_effects_level(
    effects: &oraclemcp_guard::RoutineEffectsV1,
) -> Result<oraclemcp_guard::OperatingLevel, PackageProofFailure> {
    let level = oraclemcp_guard::admit(effects, oraclemcp_guard::AdmissionContext::CustomToolCall)
        .map_err(|error| match error {
            oraclemcp_guard::EffectRefusal::AlwaysRefused(effect)
            | oraclemcp_guard::EffectRefusal::DdlTriggerEffect(effect) => {
                PackageProofFailure::RefusedEffect(effect)
            }
            oraclemcp_guard::EffectRefusal::ImpactReportNotExecutable => {
                Unknown::EffectProofUnavailable.into()
            }
        })?;
    let has = |wanted| effects.iter().any(|effect| effect == wanted);
    if has(RoutineEffect::Dml) && has(RoutineEffect::Ddl) {
        return Err(PackageProofFailure::MixedDmlDdl);
    }
    // Administrative SQL has no exact object/event projection in this port.
    // In particular, its implicit commit must never be treated as DML rollback.
    if has(RoutineEffect::Admin) {
        return Err(PackageProofFailure::RefusedEffect(RoutineEffect::Admin));
    }
    Ok(level)
}

// Projection only: effect authority comes from the already-clean engine
// invocation closure. Nested bodies use the engine's own IR lowering function.
fn project_literal_sql(
    statements: &[plsql_ir::Statement],
    closure: &plsql_engine::InvocationClosureV1,
    output: &mut Vec<String>,
    static_sql: &mut Vec<String>,
) -> Result<(), Unknown> {
    use plsql_ir::{Expr, Statement, expr::lower_expression, stmt::lower_statement_body};
    let mut pending = vec![(0_u8, statements.to_vec())];
    let mut bytes = 0_usize;
    if !closure.clean
        || !closure.unknown_reasons.is_empty()
        || closure
            .effects
            .effects
            .contains(&plsql_engine::RoutineEffect::Unknown)
    {
        return Err(Unknown::EffectProofUnavailable);
    }
    while let Some((depth, statements)) = pending.pop() {
        if depth > 32 {
            return Err(Unknown::ClosureCapExhausted);
        }
        for statement in statements {
            let mut bodies = Vec::new();
            match statement {
                Statement::ExecuteImmediate {
                    sql_literal,
                    has_bind_variables: false,
                } => {
                    let Expr::StringLit(sql) = lower_expression(&sql_literal) else {
                        return Err(Unknown::EffectProofUnavailable);
                    };
                    bytes = bytes.saturating_add(sql.len());
                    output.push(sql);
                }
                Statement::ExecuteImmediate { .. } => {
                    return Err(Unknown::EffectProofUnavailable);
                }
                Statement::OpenCursor { query_text, .. } => {
                    bytes = bytes.saturating_add(query_text.len());
                    static_sql.push(query_text);
                }
                // A complete engine closure has already resolved procedure
                // calls and modeled exact supplied output primitives. This
                // projection collects SQL only; it cannot invent purity.
                Statement::Unrecognized { .. } => {}
                Statement::If {
                    arms,
                    else_body_text,
                } => {
                    bodies.extend(arms.into_iter().map(|arm| arm.body_text));
                    bodies.extend(else_body_text);
                }
                Statement::BareLoop { body_text }
                | Statement::ForLoop { body_text, .. }
                | Statement::WhileLoop { body_text, .. }
                | Statement::NestedBlock { body_text } => bodies.push(body_text),
                _ => {}
            }
            for body in bodies {
                bytes = bytes.saturating_add(body.len());
                pending.push((depth + 1, lower_statement_body(&body)));
            }
            if bytes > MAX_MUTATION_SOURCE_BYTES
                || output.len().saturating_add(static_sql.len()) > MAX_MUTATION_SCOPES
            {
                return Err(Unknown::ClosureCapExhausted);
            }
        }
    }
    Ok(())
}

/// Order only the already-proven invocation's literal statements using the
/// engine's lossless source positions. Equal SQL is retained once per source
/// occurrence. An ambiguous/unmatched occurrence remains Unknown.
fn source_literals(
    parsed: &plsql_parser::ParseResult,
    ordinal: usize,
) -> Result<Vec<SourceLiteral>, Unknown> {
    use plsql_ir::{Expr, expr::lower_expression};
    let mut output = Vec::new();
    for token in &parsed.cst.token_tape.tokens {
        if token.kind != TokenKind::StringLiteral {
            continue;
        }
        let Expr::StringLit(sql) = lower_expression(&token.text) else {
            continue;
        };
        if output.len() >= 4096 {
            return Err(Unknown::ClosureCapExhausted);
        }
        output.push(SourceLiteral {
            unit: ordinal,
            offset: token.span.start.offset,
            sql,
        });
    }
    Ok(output)
}

fn source_ordered_literal_sql(
    literals: &[SourceLiteral],
    expected: Vec<String>,
) -> Result<Vec<String>, Unknown> {
    if expected.is_empty() {
        return Ok(expected);
    }
    let mut required = BTreeMap::new();
    for sql in &expected {
        *required.entry(sql.clone()).or_insert(0_usize) += 1;
    }
    let mut observed = BTreeMap::new();
    let mut ordered = Vec::new();
    for literal in literals {
        if required.contains_key(&literal.sql) {
            *observed.entry(literal.sql.clone()).or_insert(0_usize) += 1;
            ordered.push((literal.unit, literal.offset, literal.sql.clone()));
        }
    }
    if observed != required || ordered.len() > MAX_MUTATION_SCOPES {
        return Err(Unknown::EffectProofUnavailable);
    }
    ordered.sort_by_key(|(file, offset, _)| (*file, *offset));
    Ok(ordered.into_iter().map(|(_, _, sql)| sql).collect())
}

fn relation(dependency: &Dependency) -> Result<ResolvedObject, Unknown> {
    let kind = match dependency.object_type.as_str() {
        "TABLE" => CatalogObjectKind::Table,
        "VIEW" => CatalogObjectKind::View,
        _ => return Err(Unknown::UnsupportedMechanism),
    };
    Ok(ResolvedObject {
        owner: dependency.owner.clone(),
        name: dependency.name.clone(),
        kind,
        container: None,
        member: None,
        overloads: Vec::new(),
        quote_exact: true,
        synonym_chain: Vec::new(),
        db_link: None,
        identity: ResolvedIdentity {
            object_id: dependency.object_id,
            edition: None,
        },
    })
}

async fn prove_read_dependencies(
    cx: &Cx,
    conn: &dyn OracleConnection,
    sources: &Sources,
) -> Result<(), Unknown> {
    let mut seen = BTreeSet::new();
    for dependency in &sources.dependencies {
        if !matches!(dependency.object_type.as_str(), "TABLE" | "VIEW")
            || !seen.insert((dependency.owner.clone(), dependency.name.clone()))
        {
            continue;
        }
        let relation = relation(dependency)?;
        let relations = std::slice::from_ref(&relation);
        if resolved_relations_read_purity(cx, conn, relations, &[])
            .await
            .map_err(|_| Unknown::CatalogUnreadable)?
            != Purity::ProvenReadOnly
            || !matches!(
                fga_closure(cx, conn, relations, FgaStatementKind::Select).await,
                FgaClosure::ProvenReadOnly
            )
        {
            return Err(Unknown::EffectProofUnavailable);
        }
        observe_relation_security(cx, conn, relations)
            .await
            .map_err(|_| Unknown::EffectProofUnavailable)?;
    }
    Ok(())
}

fn mutations(
    sources: &Sources,
    run: &plsql_engine::AnalysisRun,
    closure: &plsql_engine::InvocationClosureV1,
) -> Result<Vec<MutationRequest>, Unknown> {
    let mut mutations = BTreeMap::new();
    for edge in &run.dep_graph.edges {
        if edge.kind != plsql_depgraph::EdgeKind::Writes {
            continue;
        }
        let from = run
            .dep_graph
            .nodes
            .get(&edge.from)
            .ok_or(Unknown::EffectProofUnavailable)?;
        if !closure.units.contains(from.logical_id.as_str()) {
            continue;
        }
        let to = run
            .dep_graph
            .nodes
            .get(&edge.to)
            .ok_or(Unknown::EffectProofUnavailable)?;
        let target = to.logical_id.as_str();
        let caller_owner = from
            .logical_id
            .as_str()
            .split('.')
            .next()
            .ok_or(Unknown::IdentityMismatch)?;
        let mut candidates: Vec<_> = sources
            .dependencies
            .iter()
            .filter(|dependency| {
                if !matches!(
                    dependency.object_type.as_str(),
                    "TABLE" | "VIEW" | "SYNONYM"
                ) {
                    return false;
                }
                if target.contains('.') {
                    format!("{}.{}", dependency.owner, dependency.name) == target
                } else {
                    dependency.name == target
                }
            })
            .collect();
        let qualified = target.contains('.');
        if candidates.iter().any(|dep| dep.object_type == "SYNONYM") {
            // Package member IDs omit their schema. analyze_for_call requires
            // every loaded member to have the same owner for these calls.
            let caller = from.logical_id.as_str();
            let unit = run
                .invocation_index
                .units
                .get(caller)
                .ok_or(Unknown::EffectProofUnavailable)?;
            let caller = caller.split_once('#').map_or(caller, |(name, _)| name);
            candidates.retain(|dep| {
                let same_unit = match unit.package.as_deref() {
                    Some(package) => {
                        dep.from_owner == sources.root.owner
                            && dep.from_type == "PACKAGE BODY"
                            && dep.from_name == package
                    }
                    None => caller == format!("{}.{}", dep.from_owner, dep.from_name),
                };
                same_unit && (qualified || dep.owner == dep.from_owner)
            });
        } else if candidates.iter().any(|dep| dep.owner == caller_owner) {
            candidates.retain(|dep| dep.owner == caller_owner);
        }
        let mut identities = BTreeMap::new();
        for candidate in candidates {
            // Feed the physical table to the existing mutation/callback proof.
            let physical = match candidate.synonym_chain.last() {
                None => candidate,
                Some((owner, name, id)) => sources
                    .dependencies
                    .iter()
                    .find(|table| {
                        table.from_owner == candidate.from_owner
                            && table.from_name == candidate.from_name
                            && table.from_type == candidate.from_type
                            && table.object_type == "TABLE"
                            && table.owner == *owner
                            && table.name == *name
                            && Some(table.object_id) == u64::try_from(*id).ok()
                    })
                    .ok_or(Unknown::IdentityMismatch)?,
            };
            identities.insert(
                (&physical.owner, &physical.name, physical.object_id),
                physical,
            );
        }
        if identities.len() != 1 {
            return Err(Unknown::EffectProofUnavailable);
        }
        let dependency = identities
            .into_values()
            .next()
            .ok_or(Unknown::EffectProofUnavailable)?;
        if dependency.object_type != "TABLE" {
            return Err(Unknown::UnsupportedMechanism);
        }
        mutations.insert(
            (dependency.owner.clone(), dependency.name.clone()),
            MutationRequest {
                target: relation(dependency)?,
                statement_kind: MutationStatementKind::Merge,
                columns: MutationColumns::All,
            },
        );
    }
    if mutations.len() > MAX_MUTATION_SCOPES {
        return Err(Unknown::ClosureCapExhausted);
    }
    Ok(mutations.into_values().collect())
}

mod stored_expression;

async fn analyzed_effects(
    cx: &Cx,
    conn: &dyn OracleConnection,
    sources: &Sources,
) -> Result<(oraclemcp_guard::RoutineEffectsV1, Vec<MutationRequest>), Unknown> {
    let (run, closure) = analyze(sources)?;
    let mut reference = routine(&sources.root);
    if sources.root.object_type == "PACKAGE BODY" {
        // Source fetching required exactly one catalog member with this name;
        // the engine must independently have exactly one source unit too.
        reference.overload = None;
    }
    let effects =
        crate::plsql_tools::PlsqlSideEffectOracle::from_live_source(&run, &sources.sql_columns)
            .routine_effects(&reference);
    if effects
        .iter()
        .any(|effect| effect == RoutineEffect::Unknown)
    {
        return Err(Unknown::EffectProofUnavailable);
    }
    if effects
        .iter()
        .any(|effect| matches!(effect, RoutineEffect::ReadDb | RoutineEffect::Dml))
    {
        prove_read_dependencies(cx, conn, sources).await?;
    }
    let mutations = mutations(sources, &run, &closure)?;
    if effects.iter().any(|effect| effect == RoutineEffect::Dml) && mutations.is_empty() {
        return Err(Unknown::EffectProofUnavailable);
    }
    Ok((effects, mutations))
}

#[async_trait::async_trait(?Send)]
impl MutationEffectOracle for EngineMutationEffects {
    async fn prove_source(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        source: &MutationRoutineSource,
    ) -> Result<MutationRoutineProof, Unknown> {
        let identity = read_closure_database_identity(cx, conn)
            .await
            .map_err(|_| Unknown::CatalogUnreadable)?;
        let sources = load_sources(cx, conn, source).await?;
        let binding = stored_expression::binding(cx, conn, source, &sources).await?;
        let (effects, mutations) = if binding.is_some() {
            (oraclemcp_guard::RoutineEffectsV1::default(), Vec::new())
        } else {
            analyzed_effects(cx, conn, &sources).await?
        };
        let current = load_sources(cx, conn, source).await?;
        if encoded(&sources.members) != encoded(&current.members)
            || sources.dependencies != current.dependencies
            || sources.sql_columns != current.sql_columns
            || sources.bodyless_specs != current.bodyless_specs
            || stored_expression::binding(cx, conn, source, &current).await? != binding
            || read_closure_database_identity(cx, conn)
                .await
                .map_err(|_| Unknown::CatalogUnreadable)?
                != identity
        {
            return Err(Unknown::EffectSourceMismatch);
        }
        let fingerprint = source_fingerprint(
            (
                "mutation-engine/v1",
                identity,
                source,
                sources.synthetic,
                &sources.members,
                &sources.dependencies,
                &effects,
                oraclemcp_guard::SYS_EFFECTS_TOML,
            ),
            &sources.sql_columns,
            &sources.bodyless_specs,
        );
        let fingerprint = if let Some(binding) = binding {
            digest(&encoded(&("mutation-stored-sql/v1", fingerprint, binding)))
        } else {
            fingerprint
        };
        Ok(MutationRoutineProof {
            use_context: source.use_context,
            source_sha256: source.source_sha256.clone(),
            closure_fingerprint: fingerprint,
            effects,
            mutations,
        })
    }
}

#[cfg(test)]
mod tests;
