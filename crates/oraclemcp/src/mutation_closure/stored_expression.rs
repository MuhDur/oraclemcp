//! SQL expressions that Oracle compiled into a local index or virtual column.
//! PL/SQL name resolution is used for every routine outside this closed SQL grammar.

use super::*;
use sqlparser::dialect::OracleDialect;
use sqlparser::tokenizer::{Token, Tokenizer, Whitespace};

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub(super) enum Binding {
    TextBuiltin,
    StatisticsGroup(Vec<String>),
    VirtualScalar,
    ColumnDefault,
    InMemoryJson,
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

#[derive(Clone, Copy, PartialEq)]
enum ScalarType {
    Number,
    Text,
    Date,
    Timestamp,
    Raw,
    Null,
}

fn scalar_type(
    expr: &sqlparser::ast::Expr,
    source: &MutationRoutineSource,
    depth: u8,
) -> Option<ScalarType> {
    use ScalarType::{Date, Null, Number, Raw, Text, Timestamp};
    use sqlparser::ast::{
        BinaryOperator, Expr, FunctionArg, FunctionArgExpr, FunctionArguments, UnaryOperator, Value,
    };
    let remaining = depth.checked_sub(1)?;
    let default = source.use_context == MutationRoutineUse::ColumnDefault;
    match expr {
        Expr::Value(value) => match &value.value {
            Value::Number(_, false) => Some(Number),
            Value::SingleQuotedString(_) | Value::NationalStringLiteral(_) => Some(Text),
            Value::Null => Some(Null),
            _ => None,
        },
        Expr::Identifier(id) if !default && id.quote_style == Some('"') => {
            match source.expression_columns.get(&id.value)?.as_str() {
                "NUMBER" | "FLOAT" | "BINARY_FLOAT" | "BINARY_DOUBLE" => Some(Number),
                "CHAR" | "NCHAR" | "VARCHAR2" | "NVARCHAR2" | "CLOB" | "NCLOB" => Some(Text),
                "DATE" => Some(Date),
                "RAW" => Some(Raw),
                kind if kind.starts_with("TIMESTAMP") => Some(Timestamp),
                _ => None,
            }
        }
        Expr::Identifier(id) if default && id.quote_style.is_none() => {
            match id.value.to_ascii_uppercase().as_str() {
                "SYSTIMESTAMP" | "CURRENT_TIMESTAMP" => Some(Timestamp),
                "SYSDATE" => Some(Date),
                "USER" => Some(Text),
                _ => None,
            }
        }
        Expr::Function(f)
            if !f.uses_odbc_syntax
                && f.parameters == FunctionArguments::None
                && f.within_group.is_empty()
                && f.filter.is_none()
                && f.null_treatment.is_none()
                && f.over.is_none() =>
        {
            let [part] = f.name.0.as_slice() else {
                return None;
            };
            let name = part.as_ident()?;
            if name.quote_style.is_some() {
                return None;
            }
            let name = name.value.to_ascii_uppercase();
            let args = match &f.args {
                FunctionArguments::None if default && name == "CURRENT_TIMESTAMP" => {
                    return Some(Timestamp);
                }
                FunctionArguments::List(args)
                    if args.clauses.is_empty()
                        && args.duplicate_treatment.is_none()
                        && args.args.len() <= 3 =>
                {
                    &args.args
                }
                _ => return None,
            };
            match (name.as_str(), args.as_slice()) {
                ("SYS_GUID", []) if default => Some(Raw),
                ("UPPER" | "LOWER", [FunctionArg::Unnamed(FunctionArgExpr::Expr(arg))])
                    if !default && scalar_type(arg, source, remaining)? == Text =>
                {
                    Some(Text)
                }
                _ => None,
            }
        }
        Expr::Substring {
            expr,
            substring_from: Some(start),
            substring_for,
            shorthand: true,
            special: true,
        } if !default
            && scalar_type(expr, source, remaining)? == Text
            && scalar_type(start, source, remaining)? == Number
            && substring_for
                .as_ref()
                .is_none_or(|length| scalar_type(length, source, remaining) == Some(Number)) =>
        {
            Some(Text)
        }
        Expr::Nested(inner) => scalar_type(inner, source, remaining),
        Expr::UnaryOp {
            op: UnaryOperator::Plus | UnaryOperator::Minus,
            expr,
        } => (scalar_type(expr, source, remaining)? == Number).then_some(Number),
        Expr::BinaryOp { left, op, right } => {
            match (
                scalar_type(left, source, remaining)?,
                op,
                scalar_type(right, source, remaining)?,
            ) {
                (
                    Number,
                    BinaryOperator::Plus
                    | BinaryOperator::Minus
                    | BinaryOperator::Multiply
                    | BinaryOperator::Divide,
                    Number,
                ) => Some(Number),
                (Date, BinaryOperator::Plus | BinaryOperator::Minus, Number) => Some(Date),
                (Text, BinaryOperator::StringConcat, Text) => Some(Text),
                _ => None,
            }
        }
        _ => None,
    }
}

pub(super) fn table_scalar(source: &MutationRoutineSource) -> Option<Binding> {
    use sqlparser::parser::Parser;
    if source.object_type != "EXPRESSION"
        || source.expression_storage_type.as_deref() != Some("TABLE")
        || source.source.len() >= 4000
    {
        return None;
    }
    let member = source.member.as_deref()?;
    if source.use_context == MutationRoutineUse::ColumnExpression
        && let Some(suffix) = member.strip_prefix("SYS_IME_OSON_")
        && suffix.len() == 32
        && suffix.bytes().all(|c| c.is_ascii_hexdigit())
        && source.expression_columns.get(member).map(String::as_str) == Some("RAW")
    {
        // Oracle's in-memory JSON column encodes an existing JSON value into binary OSON.
        // https://docs.oracle.com/en/database/oracle/oracle-database/21/inmem/optimizing-in-memory-expressions.html
        let tokens = tokens(&source.source)?;
        if matches!(tokens.first(), Some(Token::Word(w)) if w.quote_style.is_none() && w.value.eq_ignore_ascii_case("OSON"))
            && oraclemcp_guard::builtin_only_virtual_column_expression(member, &source.source)
            && source
                .expression_columns
                .get(column(tokens.get(2)?)?)
                .map(String::as_str)
                == Some("JSON")
        {
            return Some(Binding::InMemoryJson);
        }
    }
    let mut parser = Parser::new(&OracleDialect {})
        .try_with_sql(&source.source)
        .ok()?;
    let expr = parser.parse_expr().ok()?;
    if parser.peek_token().token != Token::EOF {
        return None;
    }
    scalar_type(&expr, source, 64)?;
    match source.use_context {
        MutationRoutineUse::ColumnExpression => Some(Binding::VirtualScalar),
        MutationRoutineUse::ColumnDefault => Some(Binding::ColumnDefault),
        _ => None,
    }
}

fn verify_scalar_column(
    source: &MutationRoutineSource,
    binding: &Binding,
    rows: &[OracleRow],
) -> Result<(), Unknown> {
    use oraclemcp_db::mutation_closure::MAX_MUTATION_CATALOG_ROWS;
    if rows.len() > MAX_MUTATION_CATALOG_ROWS {
        return Err(Unknown::RowCapExhausted);
    }
    let member = source.member.as_deref().ok_or(Unknown::InvalidInput)?;
    let mut seen = BTreeSet::new();
    for row in rows {
        let name = required(row, "COLUMN_NAME")?;
        if required(row, "OWNER")? != source.owner
            || required(row, "TABLE_NAME")? != source.name
            || !seen.insert(name)
            || source.expression_columns.get(name).map(String::as_str)
                != Some(required(row, "DATA_TYPE")?)
            || row
                .cell("DATA_TYPE_OWNER")
                .ok_or(Unknown::CatalogIncomplete)?
                .value
                .is_some()
        {
            return Err(Unknown::EffectSourceMismatch);
        }
        if name == member
            && (required(row, "DATA_DEFAULT")? != source.source
                || row.parse_i64("DEFAULT_LENGTH") != i64::try_from(source.source.len()).ok()
                || required(row, "VIRTUAL_COLUMN")?
                    != if *binding == Binding::ColumnDefault {
                        "NO"
                    } else {
                        "YES"
                    }
                || (*binding == Binding::InMemoryJson
                    && (required(row, "HIDDEN_COLUMN")? != "YES"
                        || required(row, "USER_GENERATED")? != "NO")))
        {
            return Err(Unknown::EffectSourceMismatch);
        }
    }
    if !seen.contains(member) || seen.len() != source.expression_columns.len() {
        return Err(Unknown::CatalogIncomplete);
    }
    Ok(())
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
    if sources.synthetic && sources.root.object_type == "EXPRESSION" {
        let binding = table_scalar(source).ok_or(Unknown::EffectProofUnavailable)?;
        if !sources.dependencies.is_empty() {
            return Err(Unknown::EffectProofUnavailable);
        }
        let cap = oraclemcp_db::mutation_closure::MAX_MUTATION_CATALOG_ROWS as i64 + 1;
        let rows = run_catalog_query(
            cx,
            conn,
            CatalogQueryId::MutationColumns,
            &[
                source.owner.as_str().into(),
                source.name.as_str().into(),
                cap.into(),
            ],
        )
        .await
        .map_err(|_| Unknown::CatalogUnreadable)?;
        verify_scalar_column(source, &binding, &rows)?;
        return Ok(Some(binding));
    }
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
    fn table_defaults_accept_native_values_with_typed_operands() {
        for sql in [
            "SYSTIMESTAMP",
            "SYSDATE + 1",
            "CURRENT_TIMESTAMP",
            "USER || ' updated'",
            "SYS_GUID()",
            "1.25",
            "'pending'",
            "NULL",
        ] {
            let mut input = expression(sql);
            input.use_context = MutationRoutineUse::ColumnDefault;
            assert_eq!(table_scalar(&input), Some(Binding::ColumnDefault), "{sql}");
        }
        for sql in [
            "APP.CLOCK()",
            "SYS_GUID(1)",
            "USER + 1",
            r#""ID""#,
            "SYSTIMESTAMP;",
        ] {
            let mut input = expression(sql);
            input.use_context = MutationRoutineUse::ColumnDefault;
            assert_eq!(table_scalar(&input), None, "{sql}");
        }
    }

    #[test]
    fn virtual_arithmetic_requires_numeric_references_on_the_bound_table() {
        assert_eq!(
            table_scalar(&expression(r#"("ID"+1)*2"#)),
            Some(Binding::VirtualScalar)
        );
        assert_eq!(
            table_scalar(&expression(r#"UPPER(SUBSTR("LABEL", "ID"+1, 2))"#)),
            Some(Binding::VirtualScalar)
        );
        for sql in [
            r#""LABEL"+1"#,
            r#""UNKNOWN"+1"#,
            r#"OTHER."ID"+1"#,
            "APP.F(1)",
        ] {
            assert_eq!(table_scalar(&expression(sql)), None, "{sql}");
        }
    }

    #[test]
    fn in_memory_json_binds_the_generated_form_and_local_json_column() {
        let sql = r#"OSON("J" FORMAT OSON , 'ime' RETURNING RAW(2000) NULL ON ERROR)"#;
        let mut input = expression(sql);
        let member = "SYS_IME_OSON_AABBCCDDEEFF00112233445566778899";
        input.member = Some(member.into());
        input.expression_columns.insert(member.into(), "RAW".into());
        input.expression_columns.insert("J".into(), "JSON".into());
        assert_eq!(table_scalar(&input), Some(Binding::InMemoryJson));
        for altered in [
            r#"OSON("J")"#.to_owned(),
            sql.replace("\"J\"", "\"MISSING\""),
            sql.replace("2000", "16"),
            sql.replace("'ime'", "'different'"),
            sql.replace("NULL ON ERROR", "ERROR ON ERROR"),
        ] {
            input.source = altered;
            assert_eq!(table_scalar(&input), None);
        }
        input.source = sql.into();
        input
            .expression_columns
            .insert("J".into(), "VARCHAR2".into());
        assert_eq!(table_scalar(&input), None);
        input.expression_columns.insert("J".into(), "JSON".into());
        input.expression_storage_type = Some("INDEX".into());
        assert_eq!(table_scalar(&input), None);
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
