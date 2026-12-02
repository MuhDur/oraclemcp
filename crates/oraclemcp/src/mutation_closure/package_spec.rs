use super::*;
use oraclemcp_db::mutation_closure::read_dba_effect_package_source;
use plsql_parser::{Token, ast::AstDecl};

/// A successful empty body count is authoritative only alongside the unique
/// current specification of the already identified dependency.
pub(crate) async fn bodyless_package(
    cx: &Cx,
    conn: &dyn OracleConnection,
    owner: &str,
    name: &str,
    object_id: u64,
    last_ddl_time: &str,
) -> Result<Option<MutationRoutineSource>, Unknown> {
    let rows = run_catalog_query(
        cx,
        conn,
        CatalogQueryId::EffectPackageParts,
        &[owner.into(), name.into()],
    )
    .await
    .map_err(|_| {
        tracing::warn!(
            "Incomplete package dependency: SYS.DBA_OBJECTS unavailable for the body count"
        );
        Unknown::CatalogIncomplete
    })?;
    if package_has_body(&rows, object_id)? {
        return Ok(None);
    }
    let spec = read_dba_effect_package_source(cx, conn, owner, name, false).await?;
    if spec.object_id != object_id || spec.last_ddl_time != last_ddl_time {
        return Err(Unknown::EffectSourceMismatch);
    }
    crate::plsql_tools::on_engine_stack(|| {
        let text = qualified_source(&spec)?;
        check_source(&text)
    })
    .map_err(|_| Unknown::EffectProofUnavailable)??;
    Ok(Some(spec))
}

fn package_has_body(rows: &[OracleRow], expected_id: u64) -> Result<bool, Unknown> {
    let [row] = rows else {
        return Err(Unknown::CatalogIncomplete);
    };
    if row.parse_i64("SPEC_COUNT") != Some(1)
        || row
            .parse_i64("SPEC_ID")
            .and_then(|id| u64::try_from(id).ok())
            != Some(expected_id)
    {
        return Err(Unknown::IdentityMismatch);
    }
    match row.parse_i64("BODY_COUNT") {
        Some(0) => Ok(false),
        Some(1) => Ok(true),
        _ => Err(Unknown::CatalogIncomplete),
    }
}

pub(crate) async fn revalidate_bodyless_package(
    cx: &Cx,
    conn: &dyn OracleConnection,
    prior: &MutationRoutineSource,
) -> Result<(), Unknown> {
    let current = bodyless_package(
        cx,
        conn,
        &prior.owner,
        &prior.name,
        prior.object_id,
        &prior.last_ddl_time,
    )
    .await?;
    if current.as_ref() != Some(prior) {
        return Err(Unknown::EffectSourceMismatch);
    }
    Ok(())
}

fn word(token: &Token, expected: &str) -> bool {
    token.text.eq_ignore_ascii_case(expected)
}

fn literal(token: &Token) -> bool {
    matches!(
        token.kind,
        TokenKind::StringLiteral | TokenKind::NumericLiteral
    ) || ["NULL", "TRUE", "FALSE"]
        .iter()
        .any(|name| word(token, name))
}

fn declaration(tokens: &[Token]) -> bool {
    let Some(first) = tokens.first() else {
        return false;
    };
    if word(first, "PRAGMA") {
        if let [_, name, left, target, comma, mode, right] = tokens
            && word(name, "SUPPLEMENTAL_LOG_DATA")
        {
            return left.kind == TokenKind::LParen
                && word(target, "DEFAULT")
                && comma.kind == TokenKind::Comma
                && word(mode, "READ_ONLY")
                && right.kind == TokenKind::RParen;
        }
        // RESTRICT_REFERENCES is a compiler assertion. Its asserted purity
        // supplies no evidence for the effects of a callable implementation.
        return tokens
            .get(1)
            .is_some_and(|t| word(t, "RESTRICT_REFERENCES"))
            && tokens.get(2).is_some_and(|t| t.kind == TokenKind::LParen)
            && tokens.last().is_some_and(|t| t.kind == TokenKind::RParen)
            && tokens[3..tokens.len() - 1].iter().all(|t| {
                matches!(
                    t.kind,
                    TokenKind::Identifier
                        | TokenKind::Keyword
                        | TokenKind::BuiltIn
                        | TokenKind::QuotedIdentifier
                        | TokenKind::Comma
                )
            });
    }
    let constant = tokens.get(1).is_some_and(|t| word(t, "CONSTANT"));
    if constant
        && !tokens.get(2).is_some_and(|t| {
            [
                "NUMBER",
                "PLS_INTEGER",
                "BINARY_INTEGER",
                "BOOLEAN",
                "CHAR",
                "VARCHAR2",
            ]
            .iter()
            .any(|name| word(t, name))
        })
    {
        return false;
    }
    if !constant
        && !["FUNCTION", "PROCEDURE", "TYPE", "SUBTYPE"]
            .iter()
            .any(|name| word(first, name))
    {
        return false;
    }
    let mut initialized = false;
    for (i, token) in tokens.iter().enumerate() {
        if token.kind == TokenKind::Assign || word(token, "DEFAULT") {
            initialized = true;
            let mut rest = &tokens[i + 1..];
            if let [sign, number, ..] = rest
                && matches!(sign.text.as_str(), "+" | "-")
                && number.kind == TokenKind::NumericLiteral
            {
                rest = &rest[1..];
            }
            if !rest.first().is_some_and(literal)
                || !rest
                    .get(1)
                    .is_none_or(|t| matches!(t.kind, TokenKind::Comma | TokenKind::RParen))
            {
                return false;
            }
        }
    }
    !constant || initialized
}

/// Interpret declarations only after the entire specification parsed cleanly.
/// The grammar projection does not retain record-field defaults or a constant
/// marker, so check the corresponding tokens for every declaration as well.
fn check_source(text: &str) -> Result<(), Unknown> {
    let parsed = parse_with_backend(
        text,
        FileId::new(1),
        &Antlr4RustBackend::new(),
        &ParseOptions::default(),
    );
    let [AstDecl::PackageSpec { units, .. }] = parsed.ast.root.declarations.as_slice() else {
        return Err(Unknown::EffectProofUnavailable);
    };
    if !parsed.is_clean()
        || parsed.was_recovered()
        || !units.lowered
        || !units.cursors.is_empty()
        || units.members.iter().any(|m| !m.statements.is_empty())
        || units.init_section.is_some()
        || units
            .unattributed
            .iter()
            .any(|u| u.reason != "package_pragma")
    {
        return Err(Unknown::EffectProofUnavailable);
    }
    let tokens = &parsed.cst.token_tape.tokens;
    let header = tokens
        .iter()
        .position(|t| word(t, "IS") || word(t, "AS"))
        .ok_or(Unknown::EffectProofUnavailable)?;
    let mut parts = tokens[header + 1..]
        .split(|t| t.kind == TokenKind::Semicolon)
        .filter(|s| !s.is_empty())
        .peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() && word(&part[0], "END") && part.len() <= 2 {
            return Ok(());
        }
        if !declaration(part) {
            return Err(Unknown::EffectProofUnavailable);
        }
    }
    Err(Unknown::EffectProofUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_absence_needs_a_unique_observed_package_and_an_explicit_zero() {
        let state = |count: Option<&str>| OracleRow {
            columns: vec![
                (
                    "SPEC_COUNT".into(),
                    oraclemcp_db::OracleCell::new("NUMBER", Some("1".into())),
                ),
                (
                    "SPEC_ID".into(),
                    oraclemcp_db::OracleCell::new("NUMBER", Some("45".into())),
                ),
                (
                    "BODY_COUNT".into(),
                    oraclemcp_db::OracleCell::new("NUMBER", count.map(str::to_owned)),
                ),
            ],
        };
        assert_eq!(package_has_body(&[], 45), Err(Unknown::CatalogIncomplete));
        assert_eq!(
            package_has_body(&[state(None)], 45),
            Err(Unknown::CatalogIncomplete)
        );
        assert_eq!(package_has_body(&[state(Some("0"))], 45), Ok(false));
        assert_eq!(package_has_body(&[state(Some("1"))], 45), Ok(true));
        assert_eq!(
            package_has_body(&[state(Some("2"))], 45),
            Err(Unknown::CatalogIncomplete)
        );
        assert_eq!(
            package_has_body(&[state(Some("0"))], 46),
            Err(Unknown::IdentityMismatch)
        );
    }

    #[test]
    fn bodyless_spec_requires_complete_declarations_and_literal_defaults() {
        for (decl, pure) in [
            ("n CONSTANT NUMBER := 17;", true),
            (
                "PRAGMA SUPPLEMENTAL_LOG_DATA(DEFAULT, READ_ONLY); PROCEDURE p;",
                true,
            ),
            ("PRAGMA SERIALLY_REUSABLE;", false),
            ("n CONSTANT APP.some_type := 17;", false),
            (
                "TYPE pair IS RECORD(n NUMBER DEFAULT 9); PROCEDURE p(n NUMBER DEFAULT 4);",
                true,
            ),
            ("n CONSTANT NUMBER := lookup();", false),
            ("n CONSTANT NUMBER := seq.nextval;", false),
            ("TYPE pair IS RECORD(n NUMBER DEFAULT lookup());", false),
            ("n NUMBER;", false),
            ("CURSOR c IS SELECT 1 FROM dual;", false),
        ] {
            let src = format!("CREATE PACKAGE APP.PKG AS {decl} END PKG;");
            assert_eq!(check_source(&src).is_ok(), pure, "{decl}");
        }
    }
}
