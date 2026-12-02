use oraclemcp_guard::action_envelope::{
    ActionEnvelopeV1, ActionKind, BindEnvelope, ExecLimits, OutputCapture,
};
use oraclemcp_guard::effective_dml_plan::{DmlCallerStatementV1, DmlPlanError, EffectiveDmlPlanV1};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use oraclemcp_guard::resolver::{
    CatalogGeneration, CatalogObjectKind, RawName, RawNamePart, SyntacticRole,
};
use oraclemcp_guard::scoped_grant::matcher::{GrantMismatch, ResolvedDmlTarget, match_sql};
use oraclemcp_guard::scoped_grant::rewrite::{
    GrantRewriteError, render_grant_delete, render_grant_update,
};
use oraclemcp_guard::{
    ClosureFingerprints, ColumnIdent, EffectiveCeiling, ExecGrantBinding, GrantComparison,
    GrantContainer, GrantLimits, GrantOp, GrantOperand, GrantPredicateV1, GrantTargetIdentity,
    GrantValue, LastDdlTime, OperatingLevel, ScopedGrant, ScopedGrantRequest,
};
use proptest::prelude::*;
use sqlparser::ast::{BinaryOperator, Expr, Statement, Value};
use sqlparser::dialect::OracleDialect;
use sqlparser::parser::Parser;

fn col(value: &str) -> ColumnIdent {
    ColumnIdent::new(value).unwrap()
}

fn identity() -> GrantTargetIdentity {
    GrantTargetIdentity {
        owner: "APP".into(),
        object_name: "ORDERS".into(),
        object_id: 42,
        data_object_id: Some(43),
        container: GrantContainer {
            con_id: 3,
            con_uid: 99001,
        },
        edition: Some("ORA$BASE".into()),
        catalog_generation: CatalogGeneration(8),
        resolved_via: None,
    }
}

fn predicate(column: &str, value: &str) -> GrantPredicateV1 {
    GrantPredicateV1::new(vec![GrantComparison {
        column: col(column),
        op: GrantOp::Eq,
        operand: GrantOperand::Single(GrantValue::number(value).unwrap()),
    }])
}

fn grant(verb: &str) -> ScopedGrant {
    grant_for(verb, predicate("ID", "11"))
}

fn grant_for(verb: &str, row_predicate: GrantPredicateV1) -> ScopedGrant {
    let columns = if verb == "UPDATE" {
        BTreeSet::from([col("STATUS")])
    } else {
        BTreeSet::new()
    };
    ScopedGrant::new(
        ScopedGrantRequest {
            profile: "test-profile".into(),
            binding: ExecGrantBinding::new("session", "lane", "subject", 3),
            verbs: vec![verb.into()],
            target: identity(),
            columns,
            row_predicate,
            limits: GrantLimits {
                max_rows_per_statement: 5,
                max_statements: 20,
                max_total_rows: 20,
            },
            ttl: Duration::from_secs(600),
            commit_allowed: false,
            closure: ClosureFingerprints::new(),
            last_ddl_time: LastDdlTime::new("2026-09-01T00:00:00").unwrap(),
        },
        EffectiveCeiling {
            profile_max_level: OperatingLevel::ReadWrite,
            oauth_ceiling: None,
        },
        false,
        &[7; 32],
    )
    .unwrap()
}

fn resolved() -> ResolvedDmlTarget {
    ResolvedDmlTarget {
        raw_name: RawName::new(
            [
                RawNamePart::unquoted("APP"),
                RawNamePart::unquoted("ORDERS"),
            ],
            SyntacticRole::FromFactor,
        ),
        identity: identity(),
        object_kind: CatalogObjectKind::Table,
        columns: ["ID", "STATUS", "TENANT_ID"]
            .into_iter()
            .map(|name| ColumnIdent::new(name).unwrap())
            .collect(),
        bind_types: BTreeMap::new(),
    }
}

fn plan(
    sql: &str,
    grant: &ScopedGrant,
    policy: Option<Expr>,
    cap: u64,
) -> Result<EffectiveDmlPlanV1, DmlPlanError> {
    let binds = BindEnvelope::from_binds(&[7; 32], &[]);
    let caller = DmlCallerStatementV1::parse(sql, identity(), "APP", &resolved().columns, &binds)?;
    let envelope = ActionEnvelopeV1 {
        version: 1,
        action_kind: ActionKind::ExecuteDml,
        statement_digest: ActionEnvelopeV1::statement_digest(sql),
        binds,
        commit: false,
        hold: false,
        output: OutputCapture {
            capture_dbms_output: false,
            max_lines: 0,
            max_chars: 0,
        },
        limits: ExecLimits {
            timeout_seconds: Some(5),
        },
        scoped_grant_ref: Some([4; 32]),
    };
    EffectiveDmlPlanV1::from_verified_rewrite(
        caller,
        &envelope,
        [1; 32],
        [2; 32],
        vec!["tenant".into()],
        [3; 32],
        policy,
        grant,
        cap,
    )
}

fn parse_one(sql: &str) -> Statement {
    let mut statements = Parser::parse_sql(&OracleDialect {}, sql).unwrap();
    assert_eq!(statements.len(), 1);
    statements.remove(0)
}

fn number(expr: &Expr, row: &BTreeMap<&str, i64>, binds: &BTreeMap<String, i64>) -> i64 {
    match expr {
        Expr::Nested(inner) => number(inner, row, binds),
        Expr::Identifier(identifier) => row[identifier.value.as_str()],
        Expr::Value(value) => match &value.value {
            Value::Number(text, _) => text.parse().unwrap(),
            Value::Placeholder(name) => binds[name.trim_start_matches(':')],
            _ => panic!("expected number literal"),
        },
        _ => panic!("expected number literal"),
    }
}

fn evaluate(expr: &Expr, row: &BTreeMap<&str, i64>, binds: &BTreeMap<String, i64>) -> bool {
    match expr {
        Expr::Nested(inner) => evaluate(inner, row, binds),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => evaluate(left, row, binds) && evaluate(right, row, binds),
        Expr::BinaryOp { left, op, right } => compare(
            number(left, row, binds),
            op.clone(),
            number(right, row, binds),
        ),
        _ => panic!("unsupported property expression: {expr}"),
    }
}

fn compare(left: i64, op: BinaryOperator, right: i64) -> bool {
    match op {
        BinaryOperator::Eq => left == right,
        BinaryOperator::NotEq => left != right,
        BinaryOperator::Lt => left < right,
        BinaryOperator::LtEq => left <= right,
        BinaryOperator::Gt => left > right,
        BinaryOperator::GtEq => left >= right,
        _ => panic!("unsupported property operator"),
    }
}

#[test]
fn sqlparser_rejects_update_inline_view_check_option() {
    let sql = "UPDATE (SELECT * FROM \"APP\".\"ORDERS\" WHERE \"ID\" = :omcp_g1 WITH CHECK OPTION) SET \"STATUS\" = 'ready' WHERE \"ID\" = 2";
    assert!(Parser::parse_sql(&OracleDialect {}, sql).is_err());
}

#[test]
fn grant_rewrite_update_template_parts_round_trip_and_reclassify() {
    let policy_q = Expr::BinaryOp {
        left: Box::new(Expr::Identifier(sqlparser::ast::Ident::new("TENANT_ID"))),
        op: BinaryOperator::Eq,
        right: Box::new(Expr::Value(Value::Number("7".into(), false).into())),
    };
    let plan = plan(
        "UPDATE APP.ORDERS SET STATUS = 'ready' WHERE TENANT_ID = 7",
        &grant("UPDATE"),
        Some(policy_q),
        5,
    )
    .unwrap();
    let rewrite = render_grant_update(&plan).expect("validated server template");
    assert_eq!(
        rewrite.executable_sql(),
        "UPDATE (SELECT * FROM \"APP\".\"ORDERS\" WHERE \"ID\" = :omcp_g1 WITH CHECK OPTION) SET \"STATUS\" = 'ready' WHERE ((TENANT_ID = 7) AND (TENANT_ID = 7)) AND (ROWNUM <= 5)"
    );
    assert_eq!(rewrite.binds().len(), 1);
    assert_eq!(rewrite.binds()[0].name(), "omcp_g1");
    assert!(rewrite.reclass_form().contains("AND (\"ID\" = :omcp_g1)"));
    assert!(Parser::parse_sql(&OracleDialect {}, rewrite.executable_sql()).is_err());
    assert!(Parser::parse_sql(&OracleDialect {}, rewrite.reclass_form()).is_ok());
}

#[test]
fn grant_rewrite_delete_conjunct_is_parenthesized_and_reclassifies() {
    let q = Expr::BinaryOp {
        left: Box::new(Expr::Identifier(sqlparser::ast::Ident::new("TENANT_ID"))),
        op: BinaryOperator::Eq,
        right: Box::new(Expr::Value(Value::Number("7".into(), false).into())),
    };
    let plan = plan(
        "DELETE FROM APP.ORDERS WHERE ID >= 1",
        &grant("DELETE"),
        Some(q),
        5,
    )
    .unwrap();
    let rewrite = render_grant_delete(&plan).unwrap();
    assert!(
        rewrite
            .executable_sql()
            .contains("(ID >= 1) AND (TENANT_ID = 7)")
    );
    assert!(rewrite.executable_sql().contains("AND (ROWNUM <= 5)"));
    assert!(rewrite.executable_sql().contains("AND (\"ID\" = :omcp_g1)"));
    assert_eq!(rewrite.reclass_form(), rewrite.executable_sql());
    let Statement::Delete(delete) = parse_one(rewrite.executable_sql()) else {
        panic!("expected DELETE")
    };
    let selection = delete.selection.unwrap().to_string();
    assert!(selection.contains("ID >= 1"));
    assert!(selection.contains("TENANT_ID = 7"));
    assert!(selection.contains("ROWNUM <= 5"));
    assert!(selection.contains(":omcp_g1"));
}

#[test]
fn grant_precount_and_reserved_cap_share_the_verified_predicate() {
    use oraclemcp_guard::effective_dml_plan::DmlPlanBindV1;
    use oraclemcp_guard::{ScopedGrantLookupError, ScopedGrantStore};

    for (verb, sql) in [
        ("DELETE", "DELETE FROM APP.ORDERS WHERE ID >= 1"),
        (
            "UPDATE",
            "UPDATE APP.ORDERS SET STATUS = 'ready' WHERE ID >= 1",
        ),
    ] {
        let issued = grant(verb);
        let binding = issued.binding().clone();
        let policy = Parser::new(&OracleDialect {})
            .try_with_sql("TENANT_ID = 7")
            .unwrap()
            .parse_expr()
            .unwrap();
        let plan = plan(sql, &issued, Some(policy), 5).unwrap();
        let store = ScopedGrantStore::new();
        let id = store.issue(issued).unwrap();
        let full = plan.grant_precount().unwrap();
        assert!(plan.impact_count_sql().contains("ROWNUM <= 5"));
        assert!(!full.sql().contains("ROWNUM"));
        assert_eq!(full.binds(), &[DmlPlanBindV1::Grant { index: 0 }]);
        for clause in ["ID >= 1", "TENANT_ID = 7", "\"ID\" = :omcp_g1"] {
            assert!(
                full.sql().contains(clause),
                "missing {clause} in {}",
                full.sql()
            );
        }
        for count in [0, 4, 5] {
            let reservation = store.reserve(&id, &binding, count).unwrap();
            let sql = plan.reserved_execution_sql(&reservation).unwrap();
            assert!(sql.contains(&format!("ROWNUM <= {}", count + 1)), "{sql}");
            for clause in ["ID >= 1", "TENANT_ID = 7", "\"ID\" = :omcp_g1"] {
                assert!(sql.contains(clause), "{sql}");
            }
        }
        assert!(matches!(
            store.reserve(&id, &binding, 6),
            Err(ScopedGrantLookupError::RowLimit)
        ));
        let other_id = store.issue(grant_for(verb, predicate("ID", "22"))).unwrap();
        let other = store.reserve(&other_id, &binding, 5).unwrap();
        assert!(matches!(
            plan.reserved_execution_sql(&other),
            Err(DmlPlanError::GrantMismatch)
        ));
    }
}

#[test]
fn reserved_delete_selects_the_counted_rows_through_the_breach_detection_row() {
    let grant = grant_for("DELETE", predicate("TENANT_ID", "7"));
    let binding = grant.binding().clone();
    let policy = Parser::new(&OracleDialect {})
        .try_with_sql("ID <= 15")
        .unwrap()
        .parse_expr()
        .unwrap();
    let plan = plan(
        "DELETE FROM APP.ORDERS WHERE ID >= 10",
        &grant,
        Some(policy),
        5,
    )
    .unwrap();
    let store = oraclemcp_guard::ScopedGrantStore::new();
    let id = store.issue(grant).unwrap();
    let count = plan.grant_precount().unwrap();
    let Statement::Query(query) = parse_one(&count.positional_sql().unwrap()) else {
        panic!("expected the guarded COUNT query");
    };
    let sqlparser::ast::SetExpr::Select(select) = *query.body else {
        panic!("expected one COUNT query block");
    };
    let count_predicate = select.selection.unwrap();
    let count_binds = BTreeMap::from([("1".to_owned(), 7)]);
    let delete_binds = BTreeMap::from([(plan.grant_binds()[0].name().to_owned(), 7)]);
    let rows = [
        (9, 7),
        (10, 7),
        (11, 8),
        (11, 7),
        (16, 7),
        (12, 7),
        (13, 7),
        (14, 7),
        (15, 7),
    ];
    let mut counted = Vec::new();
    for (id, tenant) in rows {
        let row = BTreeMap::from([("ID", id), ("TENANT_ID", tenant)]);
        if evaluate(&count_predicate, &row, &count_binds) {
            counted.push((id, tenant));
        }
    }
    assert_eq!(
        counted,
        [(10, 7), (11, 7), (12, 7), (13, 7), (14, 7), (15, 7)]
    );

    for reserved in [0, 2, 5] {
        let reservation = store.reserve(&id, &binding, reserved).unwrap();
        let Statement::Delete(delete) =
            parse_one(&plan.reserved_execution_sql(&reservation).unwrap())
        else {
            panic!("expected the reserved DELETE sent to Oracle");
        };
        let delete_predicate = delete.selection.unwrap();
        let mut selected = Vec::new();
        for (id, tenant) in rows {
            // Oracle assigns the next ROWNUM to a qualifying row.
            let row = BTreeMap::from([
                ("ID", id),
                ("TENANT_ID", tenant),
                ("ROWNUM", selected.len() as i64 + 1),
            ]);
            if evaluate(&delete_predicate, &row, &delete_binds) {
                selected.push((id, tenant));
            }
        }
        assert_eq!(
            selected,
            counted[..reserved as usize + 1],
            "reservation of {reserved} rows"
        );
    }
}

#[test]
fn grant_runtime_converts_typed_values_in_both_templates_without_interpolation() {
    for (value, conversion) in [
        (
            GrantValue::number("1234567890123456789.125").unwrap(),
            "TO_NUMBER(",
        ),
        (GrantValue::date("2026-03-16T12:15:00").unwrap(), "TO_DATE("),
        (
            GrantValue::timestamp("2026-03-16T12:15:00.123").unwrap(),
            "TO_TIMESTAMP(",
        ),
    ] {
        let secret = value.expose_canonical().to_owned();
        let grant = grant_for(
            "UPDATE",
            GrantPredicateV1::new(vec![GrantComparison {
                column: col("ID"),
                op: GrantOp::Eq,
                operand: GrantOperand::Single(value),
            }]),
        );
        let plan = plan(
            "UPDATE APP.ORDERS SET STATUS = 'done' WHERE TENANT_ID = 7",
            &grant,
            None,
            5,
        )
        .unwrap();
        let binding = grant.binding().clone();
        let store = oraclemcp_guard::ScopedGrantStore::new();
        let id = store.issue(grant).unwrap();
        let count = plan.grant_precount().unwrap();
        let sql = plan
            .reserved_execution_sql(&store.reserve(&id, &binding, 1).unwrap())
            .unwrap();
        for text in [sql.as_str(), count.sql()] {
            assert!(text.contains(conversion), "{text}");
            assert!(text.contains(":omcp_g1"));
            assert!(!text.contains(&secret));
        }
        assert!(count.positional_sql().unwrap().contains(":1"));
    }
}

#[test]
fn grant_rewrite_no_caller_text_concatenation() {
    let injection = plan(
        "DELETE FROM APP.ORDERS WHERE STATUS = ') OR (1=1'",
        &grant("DELETE"),
        None,
        5,
    )
    .unwrap();
    let safe = render_grant_delete(&injection).unwrap();
    assert!(safe.executable_sql().contains("STATUS = ') OR (1=1'"));
    assert!(safe.executable_sql().contains("AND (\"ID\" = :omcp_g1)"));
    assert_eq!(
        Parser::parse_sql(&OracleDialect {}, safe.executable_sql())
            .unwrap()
            .len(),
        1
    );

    assert_eq!(
        plan(
            "DELETE FROM APP.ORDERS WHERE ID = 1 OR (1 = 1)",
            &grant("DELETE"),
            None,
            5
        )
        .unwrap_err(),
        DmlPlanError::UnsupportedPredicate
    );
}

#[test]
fn grant_rewrite_requires_caller_where_and_validates_positive_integer_cap() {
    assert_eq!(
        plan("DELETE FROM APP.ORDERS", &grant("DELETE"), None, 5).unwrap_err(),
        DmlPlanError::UnsupportedPredicate
    );
    assert_eq!(
        plan(
            "UPDATE APP.ORDERS SET STATUS = 'x' WHERE ID = 11",
            &grant("UPDATE"),
            None,
            0
        )
        .unwrap_err(),
        DmlPlanError::InvalidEffectivePlan
    );
    assert_eq!(
        plan(
            "UPDATE APP.ORDERS SET STATUS = 'x' WHERE ID = 11",
            &grant("UPDATE"),
            None,
            6
        )
        .unwrap_err(),
        DmlPlanError::GrantMismatch
    );
}

#[test]
fn grant_rewrite_refuses_set_predicate_column_before_rendering() {
    assert_eq!(
        match_sql(
            &grant("UPDATE"),
            "UPDATE APP.ORDERS SET ID = 12 WHERE ID = 11",
            &resolved()
        )
        .unwrap_err(),
        GrantMismatch::SetPredicateColumn {
            column: "ID".into()
        }
    );
}

#[test]
fn grant_renderer_uses_only_the_predicate_bound_into_the_immutable_plan() {
    let sql = "UPDATE APP.ORDERS SET STATUS = 'x' WHERE ID = 11";
    let first = plan(sql, &grant("UPDATE"), None, 5).unwrap();
    let changed = plan(sql, &grant_for("UPDATE", predicate("ID", "10")), None, 5).unwrap();
    assert!(std::ptr::eq(
        render_grant_update(&first).unwrap(),
        first.rewrite()
    ));
    assert_eq!(first.grant_binds()[0].value().expose_canonical(), "11");
    assert_eq!(changed.grant_binds()[0].value().expose_canonical(), "10");
    assert_ne!(first.digest(), changed.digest());
    assert_eq!(
        render_grant_delete(&first).unwrap_err(),
        GrantRewriteError::UnsupportedVerb
    );
}

#[test]
fn policy_q_uses_the_same_bounded_resolved_predicate_grammar() {
    let sql = "UPDATE APP.ORDERS SET STATUS='x' WHERE ID=11";
    for expression in [
        "ID=TRUE",
        "ID=X'AA'",
        "UNKNOWN_COLUMN=1",
        "ID=USER_FUNC(1)",
        "ID=APP.SEQ.NEXTVAL",
        "EXISTS (SELECT 1 FROM APP.OTHER)",
        "ID=TENANT_ID",
        "ID=1 OR ID=2",
        "ID=:1",
    ] {
        let mut parser = Parser::new(&OracleDialect {})
            .try_with_sql(expression)
            .unwrap();
        let policy = parser.parse_expr().unwrap();
        assert_eq!(
            plan(sql, &grant("UPDATE"), Some(policy), 5).unwrap_err(),
            DmlPlanError::PolicyPredicateInvalid,
            "unchecked Q: {expression}"
        );
    }
    let values = std::iter::repeat_n("1", 1001).collect::<Vec<_>>().join(",");
    let expression = format!("ID IN ({values})");
    let mut parser = Parser::new(&OracleDialect {})
        .try_with_sql(&expression)
        .unwrap();
    assert_eq!(
        plan(sql, &grant("UPDATE"), Some(parser.parse_expr().unwrap()), 5).unwrap_err(),
        DmlPlanError::PolicyPredicateInvalid
    );
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 10_000, .. ProptestConfig::default() })]

    #[test]
    fn prop_rewrite_never_widens_row_set(caller_floor in 0i64..12, p_id in 0i64..12, tenant in 0i64..9) {
        let sql = format!("DELETE FROM APP.ORDERS WHERE ID >= {caller_floor}");
        let p = predicate("ID", &p_id.to_string());
        let q = Expr::BinaryOp {
            left: Box::new(Expr::Identifier(sqlparser::ast::Ident::new("TENANT_ID"))),
            op: BinaryOperator::Eq,
            right: Box::new(Expr::Value(Value::Number(tenant.to_string(), false).into())),
        };
        let plan = plan(&sql, &grant_for("DELETE", p.clone()), Some(q), 5).unwrap();
        let rewrite = render_grant_delete(&plan).unwrap();
        let binds = BTreeMap::from([(
            rewrite.binds()[0].name().to_owned(),
            rewrite.binds()[0]
                .value()
                .expose_canonical()
                .parse::<i64>()
                .unwrap(),
        )]);
        let Statement::Delete(delete) = parse_one(rewrite.executable_sql()) else { panic!("expected DELETE") };
        let selection = delete.selection.unwrap();
        for id in 0..12i64 {
            for tenant_id in 0..9i64 {
                let row = BTreeMap::from([("ID", id), ("TENANT_ID", tenant_id), ("ROWNUM", 1)]);
                let selected = evaluate(&selection, &row, &binds);
                let expected = id >= caller_floor && id == p_id && tenant_id == tenant;
                prop_assert_eq!(selected, expected);
            }
        }
    }
}

#[test]
fn grant_creation_count_selects_exact_policy_and_grant_intersection_without_cap() {
    use oraclemcp_guard::effective_dml_plan::CountQueryPlan;
    use sqlparser::ast::SetExpr;

    let grant = grant_for("UPDATE", predicate("TENANT_ID", "7"));
    let policy = parse_one("DELETE FROM APP.ORDERS WHERE ID >= 3");
    let Statement::Delete(policy) = policy else {
        unreachable!()
    };
    let (plan, values) = CountQueryPlan::for_grant_creation(
        &grant,
        &BTreeSet::from([col("ID"), col("TENANT_ID"), col("STATUS")]),
        policy.selection,
    )
    .unwrap();
    let Statement::Query(query) = parse_one(&plan.positional_sql().unwrap()) else {
        panic!("COUNT query required")
    };
    let SetExpr::Select(select) = query.body.as_ref() else {
        panic!("one count block")
    };
    let selection = select.selection.as_ref().unwrap();
    assert_eq!(values.len(), 1);
    let bind = BTreeMap::from([(
        "1".into(),
        values[0].value().expose_canonical().parse().unwrap(),
    )]);
    let mut selected = Vec::new();
    for id in 1..=12 {
        for tenant in [6, 7, 8] {
            let row = BTreeMap::from([
                ("ID", id),
                ("TENANT_ID", tenant),
                ("ROWNUM", selected.len() as i64 + 1),
            ]);
            if evaluate(selection, &row, &bind) {
                selected.push((id, tenant));
            }
        }
    }
    assert_eq!(selected, (3..=12).map(|id| (id, 7)).collect::<Vec<_>>());
}
