//! SQL expressions that Oracle compiled into a local index or virtual column.
//! PL/SQL name resolution is used for every routine outside this closed SQL grammar.

use super::*;
use sqlparser::dialect::OracleDialect;
use sqlparser::tokenizer::{Token, Tokenizer, Whitespace};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) enum Binding {
    TextBuiltin,
    StatisticsGroup(Vec<String>),
}

fn tokens(sql: &str) -> Option<Vec<Token>> {
    if sql.is_empty() || sql.len() > 4000 {
        return None;
    }
    let mut tokens = Tokenizer::new(&OracleDialect {}, sql).tokenize().ok()?;
    tokens.retain(|t| {
        !matches!(
            t,
            Token::Whitespace(Whitespace::Space | Whitespace::Tab | Whitespace::Newline)
        )
    });
    Some(tokens)
}

// The narrow grammar accepts only a comma-separated sequence of single operands.
// Whole-argument expressions, qualified names and additional clauses use routine analysis.
fn operands(tokens: &[Token]) -> Option<Vec<&Token>> {
    let (first, rest) = tokens.split_first()?;
    let mut operands = vec![first];
    for pair in rest.chunks(2) {
        let [Token::Comma, value] = pair else {
            return None;
        };
        operands.push(value);
    }
    Some(operands)
}

fn column(token: &Token) -> Option<&str> {
    let Token::Word(word) = token else {
        return None;
    };
    (word.quote_style == Some('"') && !word.value.is_empty() && word.value.len() <= 128)
        .then_some(word.value.as_str())
}

fn stored_call(source: &MutationRoutineSource) -> Option<Binding> {
    let tokens = tokens(&source.source)?;
    let [Token::Word(name), Token::LParen, args @ .., Token::RParen] = tokens.as_slice() else {
        return None;
    };
    if name.quote_style.is_some() {
        return None;
    }
    let args = operands(args)?;
    let ty = |token: &Token| {
        source
            .expression_columns
            .get(column(token)?)
            .map(String::as_str)
    };
    let text = |token: &Token| {
        matches!(token, Token::SingleQuotedString(_))
            || matches!(
                ty(token),
                Some("CHAR" | "NCHAR" | "VARCHAR2" | "NVARCHAR2" | "CLOB" | "NCLOB")
            )
    };
    let number = |token: &Token| {
        matches!(token, Token::Number(n, false) if n.bytes().all(|c| c.is_ascii_digit()))
            || matches!(
                ty(token),
                Some("NUMBER" | "FLOAT" | "BINARY_FLOAT" | "BINARY_DOUBLE")
            )
    };

    // Oracle SQL Language Reference, Single-Row Functions, UPPER, LOWER and SUBSTR:
    // https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/Single-Row-Functions.html
    // Each transforms its native scalar operands. No schema-qualified call takes this path.
    match (name.value.to_ascii_uppercase().as_str(), args.as_slice()) {
        ("UPPER" | "LOWER", [arg]) if text(arg) => Some(Binding::TextBuiltin),
        ("SUBSTR", [arg, start]) if text(arg) && number(start) => Some(Binding::TextBuiltin),
        ("SUBSTR", [arg, start, length]) if text(arg) && number(start) && number(length) => {
            Some(Binding::TextBuiltin)
        }
        ("SYS_OP_COMBINED_HASH", args) if args.len() >= 2 => {
            let names = args
                .iter()
                .map(|arg| {
                    let name = column(arg)?;
                    source
                        .expression_columns
                        .contains_key(name)
                        .then(|| name.to_owned())
                })
                .collect::<Option<Vec<_>>>()?;
            (names.iter().collect::<BTreeSet<_>>().len() == names.len())
                .then_some(Binding::StatisticsGroup(names))
        }
        _ => None,
    }
}

pub(super) async fn binding(
    cx: &Cx,
    conn: &dyn OracleConnection,
    source: &MutationRoutineSource,
    sources: &Sources,
) -> Result<Option<Binding>, Unknown> {
    if !sources.synthetic
        || !sources.dependencies.is_empty()
        || source.use_context != MutationRoutineUse::ColumnExpression
    {
        return Ok(None);
    }
    let Some(binding) = stored_call(source) else {
        return Ok(None);
    };
    if let Binding::StatisticsGroup(names) = &binding {
        let Some(member) = source.member.as_deref() else {
            return Ok(None);
        };
        if source.expression_storage_type.as_deref() != Some("TABLE")
            || !member.starts_with("SYS_STU")
            || member.len() > 128
        {
            return Ok(None);
        }

        // Oracle demonstrates this exact hidden native hash for a DBMS_STATS column group.
        // Match its registered ordered base columns. A DETERMINISTIC declaration on a
        // user function, a system-looking name, or an arbitrary expression is insufficient.
        // Oracle requires deterministic functions in virtual columns (ORA-54002).
        // https://docs.oracle.com/en/error-help/db/ora-54002/
        // https://blogs.oracle.com/sql/ora-54033-and-the-hidden-virtual-column-mystery
        // https://docs.oracle.com/en/database/oracle/oracle-database/19/refrn/ALL_STAT_EXTENSIONS.html
        let rows = run_catalog_query(
            cx,
            conn,
            CatalogQueryId::MutationColumnGroup,
            &[
                source.owner.as_str().into(),
                source.name.as_str().into(),
                member.into(),
            ],
        )
        .await
        .map_err(|_| Unknown::CatalogUnreadable)?;
        let [row] = rows.as_slice() else {
            return Err(Unknown::CatalogIncomplete);
        };
        verify_group(source, member, names, row)?;
    }
    Ok(Some(binding))
}

fn verify_group(
    source: &MutationRoutineSource,
    member: &str,
    names: &[String],
    row: &OracleRow,
) -> Result<(), Unknown> {
    let group = required(row, "COLUMN_GROUP")?;
    if required(row, "OWNER")? != source.owner
        || required(row, "TABLE_NAME")? != source.name
        || required(row, "COLUMN_NAME")? != member
        || required(row, "VIRTUAL_COLUMN")? != "YES"
        || required(row, "HIDDEN_COLUMN")? != "YES"
        || required(row, "USER_GENERATED")? != "NO"
        || required(row, "DATA_DEFAULT")? != source.source
        || row.parse_i64("DEFAULT_LENGTH") != i64::try_from(source.source.len()).ok()
        || row.parse_i64("EXTENSION_LENGTH") != i64::try_from(group.chars().count()).ok()
    {
        return Err(Unknown::EffectSourceMismatch);
    }
    let group = tokens(group).ok_or(Unknown::CatalogIncomplete)?;
    let [Token::LParen, args @ .., Token::RParen] = group.as_slice() else {
        return Err(Unknown::CatalogIncomplete);
    };
    let args = operands(args).ok_or(Unknown::CatalogIncomplete)?;
    if !args
        .into_iter()
        .map(column)
        .eq(names.iter().map(|name| Some(name.as_str())))
    {
        return Err(Unknown::EffectSourceMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oraclemcp_db::OracleCell;

    fn expression(sql: &str) -> MutationRoutineSource {
        MutationRoutineSource {
            owner: "APP".into(),
            name: "T".into(),
            member: Some("SYS_STU_1##".into()),
            object_type: "EXPRESSION".into(),
            object_id: 1,
            last_ddl_time: "2026-01-01T00:00:00".into(),
            use_context: MutationRoutineUse::ColumnExpression,
            expression_storage_type: Some("TABLE".into()),
            expression_columns: BTreeMap::from([
                ("ID".into(), "NUMBER".into()),
                ("LABEL".into(), "VARCHAR2".into()),
            ]),
            subprogram_id: None,
            compiler_settings: BTreeMap::new(),
            source: sql.into(),
            source_sha256: digest(sql.as_bytes()),
            source_line_count: 0,
        }
    }

    #[test]
    fn stored_sql_intrinsics_require_whole_call_and_native_types() {
        for sql in [
            r#"UPPER("LABEL")"#,
            r#"LOWER("LABEL")"#,
            r#"SUBSTR("LABEL",2,"ID")"#,
        ] {
            assert_eq!(
                stored_call(&expression(sql)),
                Some(Binding::TextBuiltin),
                "{sql}"
            );
        }
        for sql in [
            r#"UPPER("ID")"#,
            r#"UPPER("MISSING")"#,
            r#"UPPER("LABEL",1)"#,
            r#"UPPER("LABEL") || 'x'"#,
            r#"UPPER(LOWER("LABEL"))"#,
            r#"SUBSTR("LABEL","LABEL")"#,
            r#""UPPER"("LABEL")"#,
        ] {
            assert_eq!(stored_call(&expression(sql)), None, "{sql}");
        }
    }

    #[test]
    fn qualified_upper_and_unknown_routines_need_a_schema_effect_proof() {
        for sql in [
            r#"APP.UPPER("LABEL")"#,
            r#"APP.F_LABEL("LABEL")"#,
            r#"F_LABEL("LABEL")"#,
        ] {
            let input = expression(sql);
            assert_eq!(stored_call(&input), None);
            let root = expression_source(&input).unwrap();
            let sources = Sources {
                members: vec![root.clone()],
                root,
                dependencies: vec![],
                bodyless_specs: Vec::new(),
                sql_columns: Default::default(),
                synthetic: true,
            };
            assert!(
                matches!(analyze(&sources), Err(Unknown::EffectProofUnavailable)),
                "{sql}"
            );
        }
    }

    #[test]
    fn statistics_group_requires_exact_registration_and_full_column_names() {
        let a = format!("{}#A", "C".repeat(126));
        let b = format!("{}#B", "C".repeat(126));
        let group = format!(r#"("{a}","{b}")"#);
        let mut input = expression(&format!("SYS_OP_COMBINED_HASH{group}"));
        input.expression_columns =
            BTreeMap::from([(a.clone(), "NUMBER".into()), (b.clone(), "NUMBER".into())]);
        let Some(Binding::StatisticsGroup(names)) = stored_call(&input) else {
            panic!("native column group")
        };
        assert_eq!(names, [a.clone(), b.clone()]);
        let member = input.member.as_deref().unwrap();
        let mut row = OracleRow::default();
        for (key, value) in [
            ("OWNER", "APP"),
            ("TABLE_NAME", "T"),
            ("COLUMN_NAME", member),
            ("VIRTUAL_COLUMN", "YES"),
            ("HIDDEN_COLUMN", "YES"),
            ("USER_GENERATED", "NO"),
            ("DATA_DEFAULT", &input.source),
            ("DEFAULT_LENGTH", &input.source.len().to_string()),
            ("COLUMN_GROUP", &group),
            ("EXTENSION_LENGTH", &group.len().to_string()),
        ] {
            row.columns
                .push((key.into(), OracleCell::new("VARCHAR2", Some(value.into()))));
        }
        assert_eq!(verify_group(&input, member, &names, &row), Ok(()));
        for (key, value) in [
            ("OWNER", "OTHER"),
            ("TABLE_NAME", "OTHER"),
            ("COLUMN_NAME", "SYS_STUX"),
            ("VIRTUAL_COLUMN", "NO"),
            ("HIDDEN_COLUMN", "NO"),
            ("USER_GENERATED", "YES"),
            ("DATA_DEFAULT", "0"),
            ("DEFAULT_LENGTH", "1"),
            ("EXTENSION_LENGTH", "1"),
            ("COLUMN_GROUP", &format!(r#"("{b}","{a}")"#)),
        ] {
            let mut changed = row.clone();
            changed
                .columns
                .iter_mut()
                .find(|(k, _)| k == key)
                .unwrap()
                .1
                .value = Some(value.into());
            assert_eq!(
                verify_group(&input, member, &names, &changed),
                Err(Unknown::EffectSourceMismatch),
                "{key}"
            );
        }
        input.expression_columns.remove(&a);
        assert_eq!(stored_call(&input), None);
    }
}
