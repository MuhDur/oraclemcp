use std::borrow::Cow;

use sqlparser::dialect::OracleDialect;
use sqlparser::tokenizer::{Token, Tokenizer, Whitespace};

/// Return the unconditional spelling used for analysis of one Oracle conditional
/// DDL header. Execution and fingerprints must always use the caller's SQL.
#[must_use]
pub fn conditional_ddl_analysis_sql(sql: &str) -> Option<String> {
    // Avoid lexing ordinary SQL on every classification or catalog probe.
    if !matches!(
        sql.trim_ascii_start().as_bytes().first(),
        Some(b'C' | b'c' | b'A' | b'a' | b'D' | b'd' | b'/' | b'-')
    ) || !sql
        .as_bytes()
        .windows(6)
        .any(|s| s.eq_ignore_ascii_case(b"EXISTS"))
    {
        return None;
    }
    let tokens = Tokenizer::new(&OracleDialect {}, sql)
        .tokenize_with_location()
        .ok()?;
    let mut words = tokens
        .iter()
        .filter(|t| !matches!(t.token, Token::Whitespace(_)))
        .peekable();
    let verb = &words.next()?.token;
    let create = bare_word_is(verb, "CREATE");
    if !create && !bare_word_is(verb, "DROP") && !bare_word_is(verb, "ALTER") {
        return None;
    }
    let mut head = Vec::new();
    let start = loop {
        let next = words.next()?;
        if bare_word_is(&next.token, "IF") {
            break next.span.start;
        }
        let Token::Word(word) = &next.token else {
            return None;
        };
        if word.quote_style.is_some() || head.len() == 5 {
            return None;
        }
        head.push(word.value.to_ascii_uppercase());
    };
    // Only named DDL forms. EDITION lifecycle SQL has its own exact grammar.
    // Materialized view logs name a master after ON, not a local object here.
    let kind = head.join(" ");
    let object = match kind.as_str() {
        "TABLE"
        | "VIEW"
        | "INDEX"
        | "SEQUENCE"
        | "SYNONYM"
        | "TRIGGER"
        | "FUNCTION"
        | "PROCEDURE"
        | "PACKAGE"
        | "TYPE"
        | "MATERIALIZED VIEW"
        | "ANALYTIC VIEW"
        | "ATTRIBUTE DIMENSION"
        | "PROPERTY GRAPH"
        | "INMEMORY JOIN GROUP"
        | "DATABASE LINK"
        | "MATERIALIZED ZONEMAP"
        | "MLE ENV"
        | "MLE MODULE"
        | "CLUSTER"
        | "DOMAIN"
        | "HIERARCHY"
        | "INDEXTYPE"
        | "LIBRARY"
        | "OPERATOR"
        | "TABLESPACE"
        | "USER" => kind.as_str(),
        "DIRECTORY" | "ASSEMBLY" | "PACKAGE BODY" | "TYPE BODY" if !bare_word_is(verb, "ALTER") => {
            kind.as_str()
        }
        "UNIQUE INDEX" | "BITMAP INDEX" if create => "INDEX",
        "PUBLIC SYNONYM" | "PUBLIC DATABASE LINK" if !bare_word_is(verb, "ALTER") => kind.as_str(),
        _ if create => {
            let mut prefix = kind.as_str();
            let force = prefix
                .strip_prefix("FORCE ")
                .or_else(|| prefix.strip_prefix("NOFORCE "));
            prefix = force.unwrap_or(prefix);
            prefix = prefix
                .strip_prefix("EDITIONABLE ")
                .or_else(|| prefix.strip_prefix("NONEDITIONABLE "))
                .unwrap_or(prefix);
            match prefix {
                "VIEW" | "EDITIONING VIEW" => "VIEW",
                "FUNCTION" | "PROCEDURE" | "PACKAGE" | "PACKAGE BODY" | "TRIGGER" | "TYPE"
                | "TYPE BODY" | "SYNONYM"
                    if force.is_none() =>
                {
                    prefix
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    if create && !bare_word_is(&words.next()?.token, "NOT") {
        return None;
    }
    let exists = words.next()?;
    if !bare_word_is(&exists.token, "EXISTS") {
        return None;
    }
    let valid_name = |token: &Token| {
        let Token::Word(w) = token else { return false };
        if w.value.is_empty() || w.value.len() > 128 || w.value.chars().any(char::is_control) {
            return false;
        }
        w.quote_style == Some('"')
            || (w.quote_style.is_none()
                && w.value.as_bytes()[0].is_ascii_alphabetic()
                && w.value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_$#".contains(&b))
                && ![
                    "IF", "NOT", "EXISTS", "AS", "IS", "ON", "BEGIN", "END", "CREATE", "ALTER",
                    "DROP", "SELECT",
                ]
                .iter()
                .any(|kw| w.value.eq_ignore_ascii_case(kw)))
    };
    if !valid_name(&words.next()?.token) {
        return None;
    }
    if words.next_if(|next| next.token == Token::Period).is_some()
        && !valid_name(&words.next()?.token)
    {
        return None;
    }
    if words
        .peek()
        .is_some_and(|next| matches!(next.token, Token::Period | Token::AtSign))
    {
        return None;
    }
    // Oracle excludes data movement/partition operations and materialized-view
    // recompilation from conditional DDL. Keep those shapes on the refusal path.
    if bare_word_is(verb, "ALTER") {
        let mut tail = words.map(|w| &w.token);
        let first = tail.next();
        let second = tail.next();
        let starts = |word| first.is_some_and(|t| bare_word_is(t, word));
        let follows = |word| second.is_some_and(|t| bare_word_is(t, word));
        if (object == "TABLE"
            && (starts("MOVE")
                || (["ADD", "DROP", "COALESCE"].into_iter().any(starts) && follows("PARTITION"))))
            || (object == "MATERIALIZED VIEW"
                && (starts("COMPILE") || (starts("MERGE") && follows("PARTITIONS"))))
        {
            return None;
        }
    }
    // Convert the Oracle tokenizer's one-based character locations back to the
    // original byte slices. Never reserialize quoted names, literals or bodies.
    let offset = |location: sqlparser::tokenizer::Location| -> Option<usize> {
        let mut lines = sql.split_inclusive('\n');
        let mut byte = 0;
        for _ in 1..location.line {
            byte += lines.next()?.len();
        }
        let line = lines.next()?;
        let col = usize::try_from(location.column.checked_sub(1)?).ok()?;
        let in_line = line
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(line.len()))
            .nth(col)?;
        Some(byte + in_line)
    };
    let start = offset(start)?;
    let end = offset(exists.span.end)?;
    if sql.get(start..end)?.contains("/*+") || sql.get(start..end)?.contains("--+") {
        return None;
    }
    let mut analysis = sql.to_owned();
    let tail = sql
        .get(end..)?
        .trim_start_matches(|c: char| c.is_ascii_whitespace());
    analysis.replace_range(start..sql.len() - tail.len(), "");
    Some(analysis)
}

/// Return whether every token in `between` is ordinary layout whitespace.
///
/// Comments deliberately do not count: the parser-only grammar bridge is
/// intentionally narrower than arbitrary Oracle expression spelling. A
/// lookalike with comments remains unparseable and therefore fail-closed.
fn ordinary_whitespace(between: &[Token]) -> bool {
    between.iter().all(|token| {
        matches!(
            token,
            Token::Whitespace(Whitespace::Space | Whitespace::Newline | Whitespace::Tab)
        )
    })
}

fn bare_word_is(token: &Token, expected: &str) -> bool {
    matches!(
        token,
        Token::Word(word)
            if word.quote_style.is_none() && word.value.eq_ignore_ascii_case(expected)
    )
}

fn oracle_simple_identifier(token: &Token) -> Option<&str> {
    let Token::Word(word) = token else {
        return None;
    };
    if word.quote_style.is_some() || word.value.len() > 30 {
        return None;
    }
    let (first, rest) = word.value.as_bytes().split_first()?;
    if !first.is_ascii_alphabetic()
        || !rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'#'))
    {
        return None;
    }
    Some(&word.value)
}

fn positional_bind_number(token: &Token) -> Option<&str> {
    let Token::Number(number, _) = token else {
        return None;
    };
    let (first, rest) = number.as_bytes().split_first()?;
    if *first == b'0' || !first.is_ascii_digit() || !rest.iter().all(u8::is_ascii_digit) {
        return None;
    }
    Some(number)
}

/// `sqlparser`'s Oracle dialect does not yet parse Oracle 23ai's
/// `VECTOR_EMBEDDING(model USING :bind)` grammar. This recognizes only the
/// builtin's unqualified, identifier-and-positional-bind form and presents an
/// equivalent comma-argument form to the parser. Tokenizing first means a
/// schema-qualified, quoted, literal, or comment-spelled lookalike cannot be
/// promoted by a text match; everything outside the narrow shape remains
/// unparseable and therefore fail-closed.
pub(super) fn normalize_vector_embedding_for_parser(sql: &str) -> Cow<'_, str> {
    let Ok(tokens) = Tokenizer::new(&OracleDialect {}, sql).tokenize() else {
        return Cow::Borrowed(sql);
    };
    let significant: Vec<usize> = tokens
        .iter()
        .enumerate()
        .filter_map(|(index, token)| (!matches!(token, Token::Whitespace(_))).then_some(index))
        .collect();
    let mut rewrites = Vec::new();

    for (position, &function_index) in significant.iter().enumerate() {
        if !bare_word_is(&tokens[function_index], "VECTOR_EMBEDDING")
            || (position > 0 && matches!(tokens[significant[position - 1]], Token::Period))
        {
            continue;
        }
        let Some(&lparen_index) = significant.get(position + 1) else {
            continue;
        };
        let Some(&model_index) = significant.get(position + 2) else {
            continue;
        };
        let Some(&using_index) = significant.get(position + 3) else {
            continue;
        };
        let Some(&colon_index) = significant.get(position + 4) else {
            continue;
        };
        let Some(&bind_index) = significant.get(position + 5) else {
            continue;
        };
        let Some(&rparen_index) = significant.get(position + 6) else {
            continue;
        };

        let Some(model) = oracle_simple_identifier(&tokens[model_index]) else {
            continue;
        };
        let Some(bind) = positional_bind_number(&tokens[bind_index]) else {
            continue;
        };
        if !matches!(tokens[lparen_index], Token::LParen)
            || !bare_word_is(&tokens[using_index], "USING")
            || !matches!(tokens[colon_index], Token::Colon)
            || !matches!(tokens[rparen_index], Token::RParen)
            || !ordinary_whitespace(&tokens[function_index + 1..lparen_index])
            || !ordinary_whitespace(&tokens[lparen_index + 1..model_index])
            || tokens[model_index + 1..using_index].is_empty()
            || !ordinary_whitespace(&tokens[model_index + 1..using_index])
            || !ordinary_whitespace(&tokens[using_index + 1..colon_index])
            || colon_index + 1 != bind_index
            || !ordinary_whitespace(&tokens[bind_index + 1..rparen_index])
        {
            continue;
        }
        rewrites.push((function_index, rparen_index, model, bind));
    }

    if rewrites.is_empty() {
        return Cow::Borrowed(sql);
    }

    let mut normalized = String::with_capacity(sql.len());
    let mut cursor = 0;
    for (start, end, model, bind) in rewrites {
        normalized.extend(tokens[cursor..start].iter().map(ToString::to_string));
        normalized.push_str("VECTOR_EMBEDDING(");
        normalized.push_str(model);
        normalized.push_str(", :");
        normalized.push_str(bind);
        normalized.push(')');
        cursor = end + 1;
    }
    normalized.extend(tokens[cursor..].iter().map(ToString::to_string));
    Cow::Owned(normalized)
}
