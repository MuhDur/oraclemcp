//! Column declarations available to source-only project analysis. This input
//! is built from the admitted manifest files and never supplies a live proof.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use plsql_engine::{SqlColumnEvidence, SqlRelationColumns};
use sqlparser::{
    ast::{ColumnOption, DataType, Statement},
    dialect::OracleDialect,
    parser::Parser,
    tokenizer::{Token, Tokenizer},
};

type TableName = (String, String);

pub(super) struct ProjectColumns {
    schema: Option<String>,
    unit_owners: BTreeSet<String>,
    unknown_owner: bool,
    incomplete: bool,
    unknown_tables: BTreeSet<String>,
    tables: BTreeMap<TableName, Option<SqlRelationColumns>>,
    specs: BTreeSet<TableName>,
    bodies: BTreeSet<TableName>,
}

fn word(token: &Token, expected: &str) -> bool {
    matches!(token, Token::Word(w) if w.quote_style.is_none() && w.value.eq_ignore_ascii_case(expected))
}

fn name(value: &str, quote: Option<char>) -> Option<String> {
    match quote {
        None => Some(value.to_ascii_uppercase()),
        Some('"') => Some(value.to_owned()),
        _ => None,
    }
}

fn object_name(tokens: &[Token]) -> Option<(Option<String>, String)> {
    let Token::Word(first) = tokens.first()? else {
        return None;
    };
    let first = name(&first.value, first.quote_style)?;
    if let [Token::Period, Token::Word(last), ..] = &tokens[1..] {
        Some((Some(first), name(&last.value, last.quote_style)?))
    } else {
        Some((None, first))
    }
}

impl ProjectColumns {
    pub(super) fn new(schema: Option<&str>) -> Self {
        Self {
            schema: schema.map(str::to_owned),
            unit_owners: Default::default(),
            unknown_owner: false,
            incomplete: false,
            unknown_tables: Default::default(),
            tables: Default::default(),
            specs: Default::default(),
            bodies: Default::default(),
        }
    }

    pub(super) fn observe(&mut self, source: &str) {
        let Ok(tokens) = Tokenizer::new(&OracleDialect {}, source).tokenize() else {
            self.incomplete = true;
            return;
        };
        let tokens: Vec<_> = tokens
            .into_iter()
            .filter(|t| !matches!(t, Token::Whitespace(_)))
            .collect();
        if tokens
            .windows(2)
            .any(|p| word(&p[0], "AUTHID") && !word(&p[1], "DEFINER"))
        {
            self.unknown_owner = true;
        }
        for statement in tokens.split(|t| *t == Token::SemiColon) {
            self.declaration(statement.strip_prefix(&[Token::Div]).unwrap_or(statement));
        }
    }

    fn declaration(&mut self, statement: &[Token]) {
        let Some((verb, mut rest)) = statement.split_first() else {
            return;
        };
        let create = word(verb, "CREATE");
        if !(create || word(verb, "ALTER") || word(verb, "DROP") || word(verb, "RENAME")) {
            return;
        }
        if let [or, replace, tail @ ..] = rest
            && word(or, "OR")
            && word(replace, "REPLACE")
        {
            rest = tail;
        }
        while let [modifier, tail @ ..] = rest
            && [
                "EDITIONABLE",
                "NONEDITIONABLE",
                "GLOBAL",
                "PRIVATE",
                "TEMPORARY",
                "SHARDED",
                "DUPLICATED",
                "IMMUTABLE",
                "BLOCKCHAIN",
                "FORCE",
                "NOFORCE",
                "MATERIALIZED",
            ]
            .iter()
            .any(|k| word(modifier, k))
        {
            rest = tail;
        }
        let Some((kind, mut path)) = rest.split_first() else {
            return;
        };
        let part = word(kind, "PACKAGE") || word(kind, "TYPE");
        let body = part && path.first().is_some_and(|t| word(t, "BODY"));
        if body {
            path = &path[1..];
        }
        if word(verb, "RENAME") {
            // Either endpoint can invalidate a previously declared table.
            for endpoint in rest.split(|t| word(t, "TO")) {
                if let Some((_, object)) = object_name(endpoint) {
                    self.unknown_tables.insert(object);
                }
            }
            return;
        }
        if !part
            && ![
                "TABLE",
                "VIEW",
                "SYNONYM",
                "SEQUENCE",
                "FUNCTION",
                "PROCEDURE",
                "TRIGGER",
            ]
            .iter()
            .any(|k| word(kind, k))
        {
            return;
        }
        if let [a, b, c, tail @ ..] = path
            && word(a, "IF")
            && word(b, "NOT")
            && word(c, "EXISTS")
        {
            path = tail;
        }
        if let [a, b, tail @ ..] = path
            && word(a, "IF")
            && word(b, "EXISTS")
        {
            path = tail;
        }
        if word(verb, "ALTER") && word(kind, "TABLE") {
            for (i, pair) in path.windows(2).enumerate() {
                if word(&pair[0], "RENAME")
                    && word(&pair[1], "TO")
                    && let Some((_, name)) = object_name(&path[i + 2..])
                {
                    self.unknown_tables.insert(name);
                }
            }
        }
        let Some((owner, object)) = object_name(path) else {
            return;
        };
        let unit = part
            || ["VIEW", "FUNCTION", "PROCEDURE", "TRIGGER"]
                .iter()
                .any(|k| word(kind, k));
        let Some(owner) = owner.or_else(|| self.schema.clone()) else {
            if !word(kind, "TRIGGER") {
                self.unknown_tables.insert(object);
            }
            self.unknown_owner |= unit && create;
            return;
        };
        // Tables, views, private synonyms and named PL/SQL units share an
        // Oracle schema namespace. Triggers occupy a separate namespace.
        if !word(kind, "TRIGGER") {
            let key = (owner.clone(), object.clone());
            let columns = (create && word(kind, "TABLE"))
                .then(|| declared_columns(statement))
                .flatten();
            match self.tables.entry(key) {
                Entry::Vacant(slot) => {
                    slot.insert(columns);
                }
                Entry::Occupied(mut slot) => {
                    slot.insert(None);
                }
            }
        }
        if unit && create {
            self.unit_owners.insert(owner.clone());
            if part {
                let units = if body {
                    &mut self.bodies
                } else {
                    &mut self.specs
                };
                if !units.insert((owner, object)) {
                    self.unknown_owner = true;
                }
            }
        }
    }

    pub(super) fn finish(self) -> SqlColumnEvidence {
        let mut evidence = SqlColumnEvidence::default();
        if self.incomplete {
            return evidence;
        }
        if !self.unknown_owner && self.unit_owners.len() == 1 && self.bodies.is_subset(&self.specs)
        {
            evidence.default_owner = self.unit_owners.into_iter().next();
        }
        for ((owner, table), columns) in self.tables {
            if let Some(columns) = columns
                && !self.unknown_tables.contains(&table)
            {
                evidence
                    .relations
                    .entry(owner)
                    .or_default()
                    .insert(table, columns);
            }
        }
        evidence
    }
}

fn declared_columns(tokens: &[Token]) -> Option<SqlRelationColumns> {
    let stmts = Parser::new(&OracleDialect {})
        .with_tokens(tokens.to_vec())
        .parse_statements()
        .ok()?;
    let [Statement::CreateTable(table)] = stmts.as_slice() else {
        return None;
    };
    if table.columns.is_empty()
        || table.query.is_some()
        || table.like.is_some()
        || table.clone.is_some()
        || table.if_not_exists
    {
        return None;
    }
    let mut result = SqlRelationColumns::default();
    for column in &table.columns {
        let column_name = name(&column.name.value, column.name.quote_style)?;
        if column.data_type == DataType::Unspecified
            || result.visible.contains(&column_name)
            || result.invisible.contains(&column_name)
        {
            return None;
        }
        if column
            .options
            .iter()
            .any(|o| o.option == ColumnOption::Invisible)
        {
            result.invisible.insert(column_name);
        } else {
            result.visible.insert(column_name);
        }
    }
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn project_requires_one_unambiguous_table_with_declared_columns() {
        for conflict in [
            "CREATE TABLE app.t (other NUMBER)",
            "CREATE TABLE app.t AS SELECT id FROM app.source",
            "CREATE TABLE IF NOT EXISTS app.t (id NUMBER)",
            "ALTER TABLE app.t ADD x NUMBER",
            "ALTER TABLE app.u RENAME TO app.t",
            "CREATE VIEW app.t AS SELECT id FROM app.source",
            "CREATE MATERIALIZED VIEW app.t AS SELECT id FROM app.source",
            "CREATE PROCEDURE app.t IS BEGIN NULL; END;",
            "DROP TABLE app.t",
        ] {
            let mut project = ProjectColumns::new(None);
            project.observe("CREATE TABLE app.t (id NUMBER)");
            project.observe(conflict);
            assert!(project.finish().relations.is_empty(), "{conflict}");
        }
        let mut project = ProjectColumns::new(None);
        project.observe("CREATE TABLE app.t AS SELECT id FROM app.other");
        assert!(project.finish().relations.is_empty());
    }

    #[test]
    fn project_columns_keep_quoted_names_and_require_a_single_definer_for_implicit_owners() {
        let mut project = ProjectColumns::new(Some("APP"));
        project.observe(r#"CREATE TABLE "t" ("Id" NUMBER, id NUMBER INVISIBLE)"#);
        project.observe("CREATE FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END;");
        let evidence = project.finish();
        assert_eq!(evidence.default_owner.as_deref(), Some("APP"));
        let table = &evidence.relations["APP"]["t"];
        assert_eq!(table.visible.iter().collect::<Vec<_>>(), ["Id"]);
        assert_eq!(table.invisible.iter().collect::<Vec<_>>(), ["ID"]);
        for extra in [
            "CREATE PROCEDURE other.p IS BEGIN NULL; END;",
            "CREATE VIEW other.v AS SELECT id FROM t",
            "CREATE PROCEDURE app.p AUTHID CURRENT_USER IS BEGIN NULL; END;",
        ] {
            let mut project = ProjectColumns::new(None);
            project.observe("CREATE PROCEDURE app.f IS BEGIN NULL; END;");
            project.observe(extra);
            assert!(project.finish().default_owner.is_none(), "{extra}");
        }
    }
}
