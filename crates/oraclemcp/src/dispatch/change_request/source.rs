//! Read the header of one submitted definition the way Oracle reads it.
//!
//! The SQL parser's tokenizer takes `$$` for the start of a dollar-quoted
//! string. In PL/SQL it starts an inquiry directive such as `$$PLSQL_UNIT`, so
//! one directive made the source unreadable and two of them hid all the text
//! between them.

use super::*;
use oraclemcp_core::change_proposal::EditionObjectKindV1;

/// The dictionary read that proves the staged source stops here. More lines
/// have to be refused before the DDL, not found unverifiable after it.
pub(super) const MAX_SOURCE_LINES: usize = 8192;

pub(super) struct StageTarget {
    pub(super) kind: EditionObjectKindV1,
    pub(super) owner: String,
    pub(super) name: String,
    /// Owner and name after FOR, when this is a synonym.
    pub(super) synonym_for: Option<(String, String)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lexeme<'a> {
    /// Unquoted word or directive, for example `BEGIN`, `$IF` or `$$DEBUG`.
    Word(&'a str),
    /// Text between double quotes.
    Quoted(&'a str),
    /// String or number, whose content is data.
    Literal,
    Symbol(char),
}

/// Everything outside ASCII except a space belongs to the word it stands in,
/// so that an unusual character can never end a name early.
fn in_word(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || (!c.is_ascii() && !c.is_whitespace())
        || matches!(c, '_' | '$' | '#')
}

/// `None` when a comment, string or quoted name is not closed.
fn lex(source: &str) -> Option<Vec<Lexeme<'_>>> {
    let mut lexemes = Vec::new();
    let mut rest = source;
    while let Some(c) = rest.chars().next() {
        if c.is_ascii_whitespace() || matches!(c, '\0' | '\u{b}' | '\u{3000}') {
            rest = &rest[c.len_utf8()..];
        } else if let Some(comment) = rest.strip_prefix("--") {
            rest = comment.find('\n').map_or("", |end| &comment[end..]);
        } else if let Some(comment) = rest.strip_prefix("/*") {
            rest = &comment[comment.find("*/")? + 2..];
        } else if let Some(text) = rest.strip_prefix('\'') {
            // A doubled quote reads as two adjacent strings.
            rest = &text[text.find('\'')? + 1..];
            lexemes.push(Lexeme::Literal);
        } else if let Some(name) = rest.strip_prefix('"') {
            let end = name.find('"')?;
            lexemes.push(Lexeme::Quoted(&name[..end]));
            rest = &name[end + 1..];
        } else if c.is_ascii_digit() {
            let end = rest.find(|c: char| !c.is_ascii_digit());
            rest = end.map_or("", |end| &rest[end..]);
            lexemes.push(Lexeme::Literal);
        } else if in_word(c) {
            let end = rest.find(|c| !in_word(c)).unwrap_or(rest.len());
            let (word, after) = rest.split_at(end);
            rest = after;
            if (word.eq_ignore_ascii_case("q") || word.eq_ignore_ascii_case("nq"))
                && let Some(text) = after.strip_prefix('\'')
            {
                let open = text.chars().next()?;
                let close = match open {
                    '[' => ']',
                    '{' => '}',
                    '<' => '>',
                    '(' => ')',
                    other => other,
                };
                let text = &text[open.len_utf8()..];
                let end = text.find(&format!("{close}'"))?;
                rest = &text[end + close.len_utf8() + 1..];
                lexemes.push(Lexeme::Literal);
            } else {
                lexemes.push(Lexeme::Word(word));
            }
        } else {
            lexemes.push(Lexeme::Symbol(c));
            rest = &rest[c.len_utf8()..];
        }
    }
    Some(lexemes)
}

/// Compare with Unicode case rules: a letter such as `ſ` must not hide a word.
fn keyword(lexeme: Option<&Lexeme<'_>>, expected: &str) -> bool {
    matches!(lexeme, Some(Lexeme::Word(word)) if word.to_uppercase() == expected)
}

/// Oracle folds an unquoted name with the rules of its version and character
/// set. For the letters checked here, every database gives the same result.
fn folds_the_same_everywhere(word: &str) -> bool {
    word.chars()
        .all(|c| c.is_ascii() || c == 'ß' || (c.is_alphanumeric() && c.to_uppercase().eq([c])))
}

fn identifier(lexeme: Option<&Lexeme<'_>>) -> Result<String, ErrorEnvelope> {
    let value = match lexeme {
        Some(Lexeme::Quoted(name)) => {
            normalize_dictionary_identifier(&format!("\"{name}\""), "object name")?
        }
        Some(Lexeme::Word(name)) if name.starts_with(char::is_alphabetic) => {
            if !folds_the_same_everywhere(name) {
                return Err(invalid_args(format!(
                    "the uppercase form of the unquoted name {name} depends on the database"
                ))
                .with_next_step(
                    "write the name in double quotes, exactly as the data dictionary stores it",
                ));
            }
            normalize_dictionary_identifier(name, "object name")?
        }
        _ => {
            return Err(invalid_args(
                "stage requires an exact local schema object name",
            ));
        }
    };
    if value.len() > 128 || value.contains('"') || value.chars().any(char::is_control) {
        return Err(invalid_args("invalid Oracle object identifier"));
    }
    Ok(value)
}

/// Identify the exact dictionary target before opening a child lane. The SQL
/// classifier, catalog proofs and confirmation still run on the execution lane.
pub(super) fn stage_target(
    source: &str,
    current_schema: &str,
) -> Result<StageTarget, ErrorEnvelope> {
    let tokens = lex(source).ok_or_else(|| {
        invalid_args("stage source has an unterminated comment, string or quoted name")
    })?;
    if ["INSERT", "UPDATE", "DELETE", "MERGE", "TRUNCATE"]
        .iter()
        .any(|k| keyword(tokens.first(), k))
    {
        return Err(refused(ReasonCategory::DataChangeRefused));
    }
    if !keyword(tokens.first(), "CREATE") {
        return Err(refused(ReasonCategory::UnsupportedEditionObjectKind));
    }
    let replacing = keyword(tokens.get(1), "OR") && keyword(tokens.get(2), "REPLACE");
    let mut i = if replacing { 3 } else { 1 };
    while ["EDITIONABLE", "FORCE", "NOFORCE"]
        .iter()
        .any(|k| keyword(tokens.get(i), k))
    {
        i += 1;
    }
    if keyword(tokens.get(i), "NO") && keyword(tokens.get(i + 1), "FORCE") {
        return Err(invalid_args(
            "Oracle rejects NO FORCE; the option is one word, NOFORCE",
        ));
    }
    if keyword(tokens.get(i), "NONEDITIONABLE") || keyword(tokens.get(i), "PUBLIC") {
        return Err(refused(ReasonCategory::NoneditionableRefused));
    }
    if keyword(tokens.get(i), "TABLE") {
        return Err(
            not_editionable_error("TABLE").with_statement_outcome(StatementOutcome::NotStarted)
        );
    }
    if keyword(tokens.get(i), "EDITIONING") && keyword(tokens.get(i + 1), "VIEW") {
        i += 1;
    }
    use EditionObjectKindV1::*;
    let kind = [
        Function,
        Package,
        Procedure,
        PrivateSynonym,
        Trigger,
        Type,
        View,
    ]
    .into_iter()
    .find(|k| keyword(tokens.get(i), k.dictionary_type()))
    .ok_or_else(|| refused(ReasonCategory::UnsupportedEditionObjectKind))?;
    if !replacing {
        return Err(invalid_args("stage requires CREATE OR REPLACE"));
    }
    i += 1;
    let kind = if matches!(kind, Package | Type) && keyword(tokens.get(i), "BODY") {
        i += 1;
        if kind == Package {
            PackageBody
        } else {
            TypeBody
        }
    } else {
        kind
    };
    let first = identifier(tokens.get(i))?;
    i += 1;
    let (owner, name) = if tokens.get(i) == Some(&Lexeme::Symbol('.')) {
        let name = identifier(tokens.get(i + 1))?;
        i += 2;
        (first, name)
    } else {
        (current_schema.to_owned(), first)
    };
    if matches!(tokens.get(i), Some(Lexeme::Symbol('.' | '@'))) {
        return Err(invalid_args("stage requires one local object target"));
    }
    if !matches!(kind, View | PrivateSynonym) && source.lines().count() > MAX_SOURCE_LINES {
        return Err(invalid_args(format!(
            "stage can verify stored source of up to {MAX_SOURCE_LINES} lines"
        )));
    }
    if kind == Trigger {
        refuse_trigger_beyond_one_object(&tokens[i..])?;
    }
    let synonym_for = match kind {
        PrivateSynonym => synonym_target(&tokens[i..], current_schema)?,
        _ => None,
    };
    Ok(StageTarget {
        kind,
        owner,
        name,
        synonym_for,
    })
}

fn synonym_target(
    tokens: &[Lexeme<'_>],
    current_schema: &str,
) -> Result<Option<(String, String)>, ErrorEnvelope> {
    let Some(position) = tokens.iter().position(|t| keyword(Some(t), "FOR")) else {
        return Ok(None);
    };
    let start = position + 1;
    let first = identifier(tokens.get(start))?;
    let (target, rest) = if tokens.get(start + 1) == Some(&Lexeme::Symbol('.')) {
        let name = identifier(tokens.get(start + 2))?;
        ((first, name), start + 3)
    } else {
        ((current_schema.to_owned(), first), start + 1)
    };
    if matches!(tokens.get(rest), Some(Lexeme::Symbol('.' | '@'))) {
        return Err(invalid_args("stage requires a synonym for a local object"));
    }
    Ok(Some(target))
}

/// The catalog confirms both properties again once the trigger exists.
fn refuse_trigger_beyond_one_object(tokens: &[Lexeme<'_>]) -> Result<(), ErrorEnvelope> {
    // No word marks the end of the header reliably: columns, tables and
    // correlation names may be called CALL or COMPOUND. A body that merely
    // uses this word as a name has to quote it.
    if tokens.iter().any(|t| keyword(Some(t), "CROSSEDITION")) {
        return Err(refused(ReasonCategory::CrosseditionRefused));
    }
    // ON is reserved, so the first one names what the trigger fires on.
    let target = match tokens.iter().position(|t| keyword(Some(t), "ON")) {
        Some(on) => &tokens[on + 1..],
        None => &[],
    };
    if keyword(target.first(), "DATABASE")
        || keyword(target.first(), "SCHEMA")
        || (keyword(target.first(), "PLUGGABLE") && keyword(target.get(1), "DATABASE"))
        || (target.get(1) == Some(&Lexeme::Symbol('.')) && keyword(target.get(2), "SCHEMA"))
    {
        return Err(refused(ReasonCategory::DbSchemaTriggerRefused));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(source: &str) -> Option<ReasonCategory> {
        stage_target(source, "APP")
            .err()
            .map(|error| error.structured_reason.expect("typed refusal").category)
    }

    fn target(source: &str) -> (EditionObjectKindV1, String, String) {
        let target =
            stage_target(source, "APP").unwrap_or_else(|error| panic!("{source}: {error:?}"));
        (target.kind, target.owner, target.name)
    }

    #[test]
    fn crossedition_trigger_is_refused_behind_names_that_look_like_a_body() {
        for header in [
            "BEFORE UPDATE OF call ON t FOR EACH ROW FORWARD CROSSEDITION",
            "BEFORE UPDATE OF id, compound ON t FOR EACH ROW FORWARD CROSSEDITION",
            "BEFORE UPDATE ON call FOR EACH ROW REVERSE CROSSEDITION",
            "BEFORE UPDATE ON t REFERENCING NEW AS call FOR EACH ROW FORWARD CROSSEDITION",
            "BEFORE UPDATE ON call.t FORWARD /* x */ crossedition DISABLE",
            "BEFORE UPDATE ON t WHEN ($$a = 1) FORWARD CROSSEDITION DISABLE WHEN ($$b = 1)",
            "BEFORE UPDATE ON t FORWARD CROS\u{17f}EDITION",
            "BEFORE UPDATE ON t FORWARD\u{a0}CROSSEDITION",
        ] {
            let source = format!("CREATE OR REPLACE TRIGGER tr {header} BEGIN NULL; END;");
            assert_eq!(
                reason(&source),
                Some(ReasonCategory::CrosseditionRefused),
                "{source}"
            );
        }
        for source in [
            "CREATE OR REPLACE TRIGGER tr BEFORE UPDATE OF call ON t BEGIN NULL; END;",
            "CREATE OR REPLACE TRIGGER tr BEFORE UPDATE OF \"CROSSEDITION\" ON t -- CROSSEDITION\n\
             BEGIN x := 'FORWARD CROSSEDITION' || q'[it's CROSSEDITION]' || nq'!CROSSEDITION!'; END;",
        ] {
            assert_eq!(target(source).0, EditionObjectKindV1::Trigger);
        }
    }

    #[test]
    fn schema_and_database_triggers_are_refused_whatever_their_owner_is_called() {
        for scope in [
            "DATABASE",
            "SCHEMA",
            "PLUGGABLE DATABASE",
            "app.SCHEMA",
            "call.SCHEMA",
            "\"Declare\".SCHEMA",
            "\u{3000}SCHEMA",
            "\0DATABASE",
        ] {
            let source =
                format!("CREATE OR REPLACE TRIGGER call AFTER CREATE ON {scope} BEGIN NULL; END;");
            assert_eq!(
                reason(&source),
                Some(ReasonCategory::DbSchemaTriggerRefused),
                "{source}"
            );
        }
        assert_eq!(
            target(
                "CREATE OR REPLACE TRIGGER tr AFTER INSERT ON t BEGIN \
                 MERGE INTO a USING b ON (a.id = b.id) WHEN MATCHED THEN UPDATE SET a.n = 1; \
                 SELECT 1 INTO n FROM a JOIN b ON b.schema = 1; END;"
            )
            .0,
            EditionObjectKindV1::Trigger
        );
    }

    #[test]
    fn inquiry_directives_do_not_hide_or_break_the_source() {
        for body in [
            "BEGIN p($$PLSQL_UNIT); END;",
            "BEGIN p($$PLSQL_LINE, $$PLSQL_UNIT); END;",
            "BEGIN $IF $$flag $THEN NULL; $ELSE p; $END NULL; END;",
        ] {
            let source = format!("CREATE OR REPLACE PROCEDURE app2.p AS {body}");
            assert_eq!(
                target(&source),
                (
                    EditionObjectKindV1::Procedure,
                    "APP2".to_owned(),
                    "P".to_owned()
                ),
                "{source}"
            );
        }
        for source in [
            "CREATE OR REPLACE PROCEDURE p AS BEGIN x := 'open; END;",
            "CREATE OR REPLACE PROCEDURE p AS /* open BEGIN NULL; END;",
            "CREATE OR REPLACE PROCEDURE p AS BEGIN x := q'[open'; END;",
            "CREATE OR REPLACE PROCEDURE \"p AS BEGIN NULL; END;",
        ] {
            assert!(stage_target(source, "APP").is_err(), "{source}");
        }
    }

    #[test]
    fn a_synonym_names_one_local_target() {
        let target = |tail: &str| {
            stage_target(&format!("CREATE OR REPLACE SYNONYM s {tail}"), "APP")
                .map(|target| target.synonym_for.unwrap())
        };
        assert_eq!(
            target("FOR app2.\"t\"").unwrap(),
            ("APP2".into(), "t".into())
        );
        assert_eq!(
            target("SHARING = NONE FOR t").unwrap(),
            ("APP".into(), "T".into())
        );
        for remote in ["FOR t@link", "FOR a.t@link", "FOR a.b.c", "FOR"] {
            assert!(target(remote).is_err(), "{remote}");
        }
    }

    #[test]
    fn every_spelling_of_the_view_force_option_names_the_same_view() {
        for option in ["", "FORCE", "NOFORCE"] {
            for editioning in ["", "EDITIONING", "EDITIONABLE", "EDITIONABLE EDITIONING"] {
                let source = format!("CREATE OR REPLACE {option} {editioning} VIEW v AS SELECT 1");
                assert_eq!(
                    target(&source),
                    (EditionObjectKindV1::View, "APP".to_owned(), "V".to_owned()),
                    "{source}"
                );
            }
        }
        // Both 21c and 23ai answer ORA-00922.
        let error = stage_target("CREATE OR REPLACE NO FORCE VIEW v AS SELECT 1", "APP")
            .err()
            .unwrap();
        assert_eq!(error.error_class, ErrorClass::InvalidArguments);
        assert!(error.message.contains("NOFORCE"));
    }

    #[test]
    fn source_beyond_the_verifiable_length_is_refused_before_it_is_staged() {
        let source = |lines: usize| {
            format!(
                "CREATE OR REPLACE PROCEDURE p AS{}BEGIN NULL; END;",
                "\n".repeat(lines - 1)
            )
        };
        assert!(stage_target(&source(MAX_SOURCE_LINES), "APP").is_ok());
        let error = stage_target(&source(MAX_SOURCE_LINES + 1), "APP")
            .err()
            .unwrap();
        assert_eq!(error.error_class, ErrorClass::InvalidArguments);
    }

    #[test]
    fn a_name_is_never_folded_by_guesswork() {
        for (written, stored) in [
            ("p_1$#", "P_1$#"),
            ("\"größe\"", "größe"),
            ("GRÖßE", "GRÖßE"),
            ("\"GRÖßE\"", "GRÖßE"),
        ] {
            let source = format!("CREATE OR REPLACE PROCEDURE {written} AS BEGIN NULL; END;");
            assert_eq!(target(&source).2, stored, "{source}");
        }
        for written in ["größe", "gro\u{308}sse", "ŷ", "app.größe", "größe.p"] {
            let source = format!("CREATE OR REPLACE PROCEDURE {written} AS BEGIN NULL; END;");
            let error = stage_target(&source, "APP").err().expect(&source);
            assert_eq!(error.error_class, ErrorClass::InvalidArguments);
            assert!(
                error.next_steps.iter().any(|step| step.contains("quotes")),
                "{error:?}"
            );
        }
    }
}
