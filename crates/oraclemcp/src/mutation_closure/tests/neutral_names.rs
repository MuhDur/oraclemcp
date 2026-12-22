//! A closure must not depend on how the functions in it are named.

use super::*;

const EVIL: &str =
    "IS PRAGMA AUTONOMOUS_TRANSACTION; BEGIN DELETE FROM LOG WHERE ID = 1; COMMIT; RETURN 1; END;";
const PURE: &str = "IS BEGIN RETURN 1; END;";

/// The first unit is the invoked one: a trigger, a function, or member F of a
/// package body. Every other unit is a dependency of it. `T` has the columns ID
/// and STATUS.
fn proven(units: &[(&str, &str, String)]) -> bool {
    let member = |(kind, name, text): &(&str, &str, String)| MutationRoutineSource {
        use_context: MutationRoutineUse::DmlTrigger,
        owner: "APP".into(),
        name: (*name).into(),
        object_type: (*kind).into(),
        member: (*kind == "PACKAGE BODY").then(|| "F".into()),
        subprogram_id: None,
        object_id: 1,
        last_ddl_time: "2026-01-01T00:00:00".into(),
        compiler_settings: Default::default(),
        expression_columns: Default::default(),
        expression_storage_type: None,
        source: format!("{kind} {name} {text}"),
        source_sha256: String::new(),
        source_line_count: 1,
    };
    let members: Vec<_> = units.iter().map(member).collect();
    let root = members[0].clone();
    let dependency = |owner: &str, name: &str, kind: &str| Dependency {
        from_owner: "APP".into(),
        from_name: root.name.clone(),
        from_type: root.object_type.clone(),
        owner: owner.into(),
        name: name.into(),
        object_type: kind.into(),
        object_id: 1,
        last_ddl_time: root.last_ddl_time.clone(),
        dependency_type: "HARD".into(),
        synonym_chain: Vec::new(),
    };
    let dependencies = [("SYS", "DUAL", "TABLE"), ("APP", "T", "TABLE")]
        .into_iter()
        .chain(
            units[1..]
                .iter()
                .map(|(kind, name, _)| ("APP", *name, *kind)),
        )
        .map(|(owner, name, kind)| dependency(owner, name, kind))
        .collect();
    let columns = plsql_engine::SqlRelationColumns {
        visible: ["ID".to_owned(), "STATUS".to_owned()].into(),
        invisible: Default::default(),
    };
    let arguments = root.member.is_some().then_some([].as_slice());
    let sources = Sources {
        root: root.clone(),
        members,
        dependencies,
        sql_columns: plsql_engine::SqlColumnEvidence {
            default_owner: Some("APP".into()),
            relations: [("APP".to_owned(), [("T".to_owned(), columns)].into())].into(),
        },
        bodyless_specs: Vec::new(),
        synthetic: false,
    };
    analyze_for_call(&sources, arguments).is_ok()
}

fn trigger(name: &'static str, body: &str) -> (&'static str, &'static str, String) {
    let text = format!("BEFORE UPDATE ON APP.T FOR EACH ROW DECLARE n NUMBER; BEGIN {body} END;");
    ("TRIGGER", name, text)
}

fn function(name: &'static str, body: &str) -> (&'static str, &'static str, String) {
    let text = format!("(a VARCHAR2 DEFAULT NULL) RETURN NUMBER {body}");
    ("FUNCTION", name, text)
}

/// Package PKG, whose member F has `body`, with further members.
fn package(members: &[(&str, &str)], body: &str) -> Vec<(&'static str, &'static str, String)> {
    let mut spec = "AUTHID DEFINER AS FUNCTION F RETURN NUMBER; ".to_owned();
    let mut code = "AS ".to_owned();
    for (head, body) in members {
        spec += &format!("{head}; ");
        code += &format!("{head} {body} ");
    }
    code += &format!("FUNCTION F RETURN NUMBER IS n NUMBER; BEGIN {body} RETURN n; END; END;");
    vec![
        ("PACKAGE BODY", "PKG", code),
        ("PACKAGE", "PKG", spec + "END;"),
    ]
}

const ONE: &str = "SELECT 1 INTO n FROM SYS.DUAL;";
const NEW: &str = "SELECT NEW('1') INTO n FROM SYS.DUAL;";

#[test]
fn a_function_that_the_engine_takes_for_syntax_leaves_the_closure_unproven() {
    let mut admitted = Vec::new();
    for (name, call) in [
        ("MAXVALUE", "MAXVALUE"),
        ("SOME", "SOME('1')"),
        ("NEW", "NEW('1')"),
        ("USING", "USING('1')"),
        ("CONNECT_BY_ROOT", "CONNECT_BY_ROOT('1')"),
    ] {
        let select = format!("SELECT {call} INTO n FROM SYS.DUAL;");
        let handler = format!("{ONE} EXCEPTION WHEN OTHERS THEN {select}");
        for body in [&select, &handler] {
            for effect in [EVIL, PURE] {
                let units = [trigger("TRG", body), function(name, effect)];
                if proven(&units) {
                    admitted.push(body.clone());
                }
            }
        }
    }
    assert_eq!(admitted, [""; 0]);
}

#[test]
fn a_package_member_with_an_unseen_call_is_unproven() {
    let head = "FUNCTION NEW(a VARCHAR2) RETURN NUMBER";
    let own = proven(&package(&[(head, EVIL)], NEW));
    // Another member calls the same function so that the engine sees it.
    let other = "IS n NUMBER; BEGIN SELECT APP.\"NEW\"('1') INTO n FROM SYS.DUAL; END;";
    let mut units = package(&[("PROCEDURE O", other)], NEW);
    units.push(function("NEW", EVIL));
    let schema = proven(&units);
    // The call is in the initialization of the package.
    let mut units = package(&[], ONE);
    let body = units[0].2.strip_suffix("END;").unwrap().to_owned();
    units[0].2 = body.replacen("AS ", "AS g NUMBER; ", 1)
        + "BEGIN SELECT NEW('1') INTO g FROM SYS.DUAL; END;";
    units.push(function("NEW", EVIL));
    assert_eq!([own, schema, proven(&units)], [false; 3]);
}

#[test]
fn ordinary_code_with_functions_stays_proven() {
    let pure = "SELECT PUREFN('1') INTO n FROM SYS.DUAL;";
    assert!(proven(&[trigger("TRG", pure), function("PUREFN", PURE)]));
    assert!(proven(&[trigger("PUREFN", pure), function("PUREFN", PURE)]));
    let nested = [
        trigger("TRG", "SELECT OUTERFN('1') INTO n FROM SYS.DUAL;"),
        function(
            "OUTERFN",
            &format!("IS n NUMBER; BEGIN {pure} RETURN n; END;"),
        ),
        function("PUREFN", PURE),
    ];
    assert!(proven(&nested));

    let q = ("FUNCTION Q(a VARCHAR2) RETURN NUMBER", PURE);
    let own = "SELECT Q('1') INTO n FROM SYS.DUAL;";
    assert!(proven(&package(&[q], own)), "own function");
    assert!(
        proven(&package(&[q], ONE)),
        "own function that F leaves alone"
    );
    // Only the other member runs the function; whoever calls F does not.
    for call in ["NEW('1')", "APP.\"NEW\"('1')"] {
        let other = format!("IS n NUMBER; BEGIN SELECT {call} INTO n FROM SYS.DUAL; END;");
        let mut units = package(&[("PROCEDURE O", &other)], ONE);
        units.push(function("NEW", EVIL));
        assert!(proven(&units), "{call}");
    }
}

#[test]
fn a_function_may_share_its_name_with_something_else() {
    for (head, body) in [
        (
            "FUNCTION STATUS RETURN NUMBER",
            "SELECT STATUS INTO n FROM APP.T;",
        ),
        (
            "FUNCTION STATUS RETURN NUMBER",
            "SELECT x.STATUS INTO n FROM APP.T x WHERE x.STATUS = 1;",
        ),
        ("FUNCTION T RETURN NUMBER", "SELECT ID INTO n FROM APP.T;"),
    ] {
        let without = package(&[], body);
        assert!(proven(&without), "the engine proves this query: {body}");
        assert!(proven(&package(&[(head, PURE)], body)), "{head}: {body}");
    }
    let count = "IS n NUMBER; BEGIN SELECT COUNT(*) INTO n FROM APP.T; END;";
    let count = [
        ("FUNCTION COUNT(a NUMBER) RETURN NUMBER", PURE),
        ("PROCEDURE O", count),
    ];
    assert!(proven(&package(&count, ONE)));
}

#[test]
fn package_queries_with_a_hidden_call_are_refused() {
    for sql in [
        "SELECT MAXVALUE FROM SYS.DUAL",
        "SELECT NEW('1') FROM SYS.DUAL",
        "DELETE FROM T WHERE ID = 1",
    ] {
        assert!(check_package_query(sql).is_err(), "{sql}");
    }
    assert_eq!(check_package_query("SELECT NVL(ID, 1) FROM APP.T"), Ok(()));
}
