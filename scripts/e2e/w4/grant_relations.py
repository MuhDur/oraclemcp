"""W13 scoped-grant races and metamorphic relations through the external MCP client.

Two step kinds, run by the driver's `run_steps` on the case's own session:

- `grant_race`: one scoped-grant use is held inside Oracle on a row lock that
  the independent fixture connection owns. Ordering is an event barrier: the
  contenders are sent only after Oracle's V$SESSION reports the use waiting on
  that lock. A second MCP session's contender must answer while the use is
  still held; the same session's contender is issued meanwhile and may only
  complete after the use, which the lock release then lets finish.
  What this proves is ordering and a single outcome, not parallel reservation:
  grants are session-bound (the second session sees GRANT_UNKNOWN) and one
  session serializes its calls, so two uses of one grant never race inside the
  grant store here. Atomic reservation under real parallelism is proven
  in-process (T13.x), not by this external client. Each case describes its
  claim per transport in `proves`, which the JSONL row carries.
- `grant_battery`: a bounded statement battery from a fixed seed, checked
  against one metamorphic relation per kind (`outside_scope`,
  `rewrite_subset`, `refusal_set`).

The driver module is passed in as `d`; this module never builds MCP frames or
Oracle connections of its own.
"""

import concurrent.futures
import copy
import random
import re
import secrets
import time


RACE_FIELDS = {"holder", "holder_expect", "lock_sql", "marker", "same_session", "other_session", "proves"}
CONTENDER_FIELDS = {"tool", "arguments", "expect"}
BATTERY_KINDS = {"outside_scope", "rewrite_subset", "refusal_set"}
MAX_BATTERY = 24
OWNED_TABLE = r"\$\{owner\}\.(GO_[A-Z]{3}_\$\{run_id\})"
LOCK_SQL = re.compile(r"SELECT ID FROM " + OWNED_TABLE + r" WHERE ID = \d+ FOR UPDATE")
TAG = re.compile(r"W4G_[A-Z]{3}_\$\{run_id\}")
ITEM_TAG = re.compile(r"/\* W4G_[A-Z]{3}_\$\{run_id\}_[0-9]{2} \*/$")
# A captured scoped-grant reference in case JSON.
GRANT_CAPTURE = re.compile(r"\$\{cap:([a-z][a-z0-9_]{0,31})\}")
# The expanded tag of one refusal_set item, as it appears in the statement sent.
TAG_IN_SQL = re.compile(r"W4G_[A-Z]{3}_W4[0-9]{4}[A-F0-9]{6}_[0-9]{2}")
# Case SQL is checked against an allowlist of the vocabulary the W13 cases use.
# Anything outside it (another schema, an unqualified object, a function, an
# inline view, a comma join, a comment) is refused instead of parsed.
SQL_KEYWORDS = {"UPDATE", "SET", "WHERE", "DELETE", "FROM", "INSERT", "INTO", "VALUES", "MERGE", "USING", "ON",
                "WHEN", "MATCHED", "THEN", "SELECT", "AS", "AND", "OR", "NOT", "IN", "BETWEEN", "IS", "NULL",
                "DATE", "RETURNING", "PARTITION"}
SQL_FUNCTIONS = {"UPPER", "TO_CHAR"}
SQL_COLUMNS = {"ID", "TENANT_ID", "STATUS", "UPDATED_AT"}
SQL_PARTITIONS = {"P1", "P2"}
# A run-owned object reference, written exactly so: ${owner}.GO_XXX_${run_id}[@W4L_${run_id}].
RUN_OBJECT = re.compile(r"\$\{owner\}\.(GO_[A-Z]{3}_\$\{run_id\})(@W4L_\$\{run_id\})?")
# The only comment a case statement may carry: its run tag.
TAG_COMMENT = re.compile(r"/\* W4G_[A-Z]{3}_\$\{run_id\}(?:_[0-9]{2})? \*/")
SQL_TOKEN = re.compile(r"""
    (?P<space>\s+)
  | (?P<tag>/\*\ W4G_[A-Z]{3}_\$\{run_id\}(?:_[0-9]{2})?\ \*/)
  | (?P<literal>'(?:[^']|'')*')
  | (?P<object>\$\{owner\}\.GO_[A-Z]{3}_\$\{run_id\}(?:@W4L_\$\{run_id\})?)
  | (?P<template>\{[a-z_]+\})
  | (?P<bind>:w4_[a-z0-9_]+)
  | (?P<number>[0-9]+(?:\.[0-9]+)?)
  | (?P<word>[A-Za-z][A-Za-z0-9_]*)
  | (?P<op><=|>=|<>|!=|[(),.=<>+*-])
""", re.X)
SIGNATURE_FIELDS = ("isError", "error_class", "statement_outcome", "grant_code")
DML_EXECUTIONS = ("SELECT NVL(SUM(EXECUTIONS), 0) FROM V$SQL WHERE PARSING_SCHEMA_NAME = :owner "
                  "AND COMMAND_TYPE IN (2, 6, 7, 189) AND INSTR(UPPER(SQL_TEXT), :name) > 0")
# A statement Oracle rejects at parse leaves no V$SQL row, but it still counts
# as a parse failure on the session that sent it. Per owner session, so a
# forwarded statement that never parsed is visible too.
OWNER_PARSE_FAILURES = ("SELECT S.SID, S.SERIAL#, T.VALUE FROM V$SESSION S "
                        "JOIN V$SESSTAT T ON T.SID = S.SID "
                        "JOIN V$STATNAME N ON N.STATISTIC# = T.STATISTIC# "
                        "WHERE S.USERNAME = :owner AND N.NAME = 'parse count (failures)'")


class RelationError(ValueError):
    pass


def check(ok, message):
    if not ok:
        raise RelationError(message)


# ---------------------------------------------------------------- run-owned SQL

def sql_tokens(sql, tags=False):
    """Case SQL as (kind, upper-cased text) tokens; anything the allowlist does not know is refused."""
    tokens, position = [], 0
    while position < len(sql):
        match = SQL_TOKEN.match(sql, position)
        check(match is not None, f"case SQL has an unaccepted character at {sql[position:position + 20]!r}")
        kind = match.lastgroup
        text = match.group(0)
        position = match.end()
        if kind == "space":
            continue
        if kind == "tag":
            check(tags, "case SQL carries a comment")
            continue
        check(not (kind == "literal" and tokens and tokens[-1][0] == "word" and match.start() > 0
                   and not sql[match.start() - 1].isspace()),
              "prefixed literals (q'', N'') are not accepted in case SQL")
        tokens.append((kind, text if kind in {"literal", "object", "template", "bind"} else text.upper()))
    return tokens


def check_tokens(tokens, tables):
    """Every word is a keyword, an allowed column, function or partition, DUAL, or a declared alias."""
    aliases = set()
    for index, (kind, text) in enumerate(tokens):
        before = tokens[index - 1] if index else (None, None)
        after = tokens[index + 1] if index + 1 < len(tokens) else (None, None)
        if kind == "object":
            owned = RUN_OBJECT.fullmatch(text)
            check(owned.group(1) in tables, f"{text} is not a watched run-owned GO_ table")
            check(before in {("word", "UPDATE"), ("word", "FROM"), ("word", "INTO")},
                  f"{text} may only follow UPDATE, FROM or INTO")
            if after[0] == "word" and re.fullmatch(r"[A-Z]", after[1]):
                aliases.add(after[1])
        elif kind == "word":
            if text in SQL_KEYWORDS:
                continue
            if text in SQL_FUNCTIONS:
                check(after == ("op", "("), f"function {text} must be called")
            elif text in SQL_COLUMNS:
                check(after != ("op", "("), f"{text} is a column, not a function")
            elif text in SQL_PARTITIONS:
                check(index >= 2 and tokens[index - 2:index] == [("word", "PARTITION"), ("op", "(")],
                      f"{text} may only name a partition")
            elif text == "DUAL":
                check(before == ("word", "FROM") and after not in {("op", "."), ("op", "("), ("op", ",")},
                      "DUAL may only stand alone after FROM")
            elif re.fullmatch(r"[A-Z]", text) and (before[0] == "object" or before == ("op", ")")):
                aliases.add(text)
            elif re.fullmatch(r"[A-Z]", text) and text in aliases:
                check(after == ("op", ".") and index + 2 < len(tokens) and tokens[index + 2][0] == "word"
                      and tokens[index + 2][1] in SQL_COLUMNS, f"alias {text} may only qualify a column")
            else:
                raise RelationError(f"{text} is outside the case SQL vocabulary")
        elif kind == "op" and text == ".":
            check(before[0] == "word" and before[1] in aliases and after[0] == "word" and after[1] in SQL_COLUMNS,
                  "a dotted name must be alias.column")
        elif kind == "op" and text == ",":
            check(before != ("word", "DUAL") and before[0] != "object",
                  "comma joins are not accepted in case SQL")


def run_owned_statement(sql, tables, tags=False):
    """One UPDATE/DELETE/INSERT/MERGE whose target, and every object it names, is a watched run-owned table.

    The target follows the verb directly (no inline view); returns its table name.
    """
    tokens = sql_tokens(sql, tags)
    check(tokens and tokens[0] in {("word", "UPDATE"), ("word", "DELETE"), ("word", "INSERT"), ("word", "MERGE")},
          "case statement must be one UPDATE, DELETE, INSERT or MERGE")
    lead = {"UPDATE": [], "DELETE": [("word", "FROM")], "INSERT": [("word", "INTO")],
            "MERGE": [("word", "INTO")]}[tokens[0][1]]
    check(tokens[1:1 + len(lead)] == lead and len(tokens) > 1 + len(lead) and tokens[1 + len(lead)][0] == "object",
          "the statement target must directly follow the verb as a run-owned object")
    check_tokens(tokens, tables)
    return RUN_OBJECT.fullmatch(tokens[1 + len(lead)][1]).group(1)


def run_owned_fragment(text, tables):
    """A predicate fragment that may read only DUAL and watched run-owned tables."""
    tokens = sql_tokens(text)
    check(tokens and tokens[0][1] not in {"UPDATE", "DELETE", "INSERT", "MERGE"},
          "a predicate fragment is not a statement")
    check_tokens(tokens, tables)


TRIGGER_VALUE = r"(?:'(?:[^']|'')*'|DATE '[0-9]{4}-[0-9]{2}-[0-9]{2}'|[0-9]+|SYSDATE)"
TRIGGER_DDL = re.compile(
    r"CREATE TRIGGER \$\{owner\}\.[A-Z][A-Z0-9_]*_\$\{run_id\} (?:BEFORE|AFTER) "
    r"(?:INSERT|UPDATE|INSERT OR UPDATE) ON \$\{owner\}\.GO_[A-Z]{3}_\$\{run_id\} FOR EACH ROW BEGIN"
    r"(?: :NEW\.(?:" + "|".join(sorted(SQL_COLUMNS)) + r") := " + TRIGGER_VALUE + r";)+ END;")


def run_owned_trigger_ddl(sql):
    """A row trigger on a run-owned GO_ table whose body only assigns :NEW columns to constants.

    Matched whole, single-spaced and comment-free: the table is the one after ON,
    and the body can neither run other DML nor dynamic SQL.
    """
    return TRIGGER_DDL.fullmatch(sql) is not None


# ---------------------------------------------------------------- validation

def validate_race(case, step, index, steps):
    race = step["grant_race"]
    check(set(step) == {"grant_race"} and isinstance(race, dict) and set(race) == RACE_FIELDS,
          "grant_race needs exactly holder, holder_expect, lock_sql, marker, same_session, other_session, proves")
    # `proves` is a description for the JSONL row; no code branches on it.
    check(isinstance(race["proves"], str) and race["proves"].strip(), "grant_race needs a `proves` description")
    check(case["case_id"].startswith("w4_request_grant_concurrent_")
          and case.get("profile_variant") == "synthetic_owner_rw",
          "grant_race is reserved for the run-owned W13 concurrency cases")
    lock = LOCK_SQL.fullmatch(race["lock_sql"]) if isinstance(race["lock_sql"], str) else None
    check(lock is not None, "grant_race lock_sql must lock one row of a run-owned GO_ table")
    check(race["marker"] == lock.group(1),
          "grant_race marker must be the locked table, the name the held UPDATE carries")
    holder = race["holder"]
    check(isinstance(holder, dict) and set(holder) == {"sql", "scoped_grant"}
          and re.fullmatch(r"\$\{cap:[a-z][a-z0-9_]{0,31}\}", str(holder["scoped_grant"]))
          and holder["sql"].lstrip().upper().startswith("UPDATE ")
          and TAG.search(holder["sql"]),
          "grant_race holder is one tagged scoped-grant UPDATE of the locked table")
    check(run_owned_statement(holder["sql"], {lock.group(1)}, tags=True) == lock.group(1),
          "grant_race holder must update exactly the locked table")
    for name in ("same_session", "other_session"):
        contender = race[name]
        check(isinstance(contender, dict) and set(contender) == CONTENDER_FIELDS
              and contender["tool"] in {"oracle_execute", "oracle_request_grant"}
              and isinstance(contender["arguments"], dict),
              f"grant_race {name} needs an oracle_execute or oracle_request_grant call and expect")
        if contender["tool"] == "oracle_execute":
            check(isinstance(contender["arguments"].get("sql"), str)
                  and run_owned_statement(contender["arguments"]["sql"], {lock.group(1)}, tags=True)
                  == lock.group(1), f"grant_race {name} must run its statement on the locked table")
    check(index + 1 < len(steps) and set(steps[index + 1]) == {"db_reread"},
          "grant_race mutates under a grant and needs an immediate independent db_reread step")


def rewrite_scope(case, spec, policy_predicates):
    """P and Q of a rewrite_subset battery, each read from the one place that enforces it.

    P is the row predicate of the case's own grant preview; Q is the sql_policy
    require_predicate fragment the driver writes into this case's profile. The
    battery restates neither, so the relation cannot drift from what the server enforces.
    """
    check(case.get("profile_variant") == "synthetic_owner_policy"
          and case["case_id"] in (policy_predicates or {}),
          "rewrite_subset runs only on a policy case whose sql_policy rule supplies Q")
    previews = [step["arguments"] for step in case.get("steps", [])
                if isinstance(step, dict) and step.get("tool") == "oracle_request_grant"
                and isinstance(step.get("arguments"), dict) and step["arguments"].get("action") == "preview"]
    check(len(previews) == 1, "rewrite_subset needs exactly one grant preview step to take P from")
    target = previews[0].get("target") or {}
    check(target.get("owner") == spec["owner"] and [target.get("table")] == spec["watch"],
          "the grant preview must target the battery's one watched table")
    terms = previews[0].get("predicate")
    check(isinstance(terms, list) and terms
          and all(isinstance(term, dict) and set(term) == {"column", "op", "value"}
                  and term["column"] in SQL_COLUMNS and term["op"] == "eq" and type(term["value"]) is int
                  for term in terms),
          "P is rendered only from integer equality terms of the grant predicate")
    return (" AND ".join(f"{term['column']} = {term['value']}" for term in terms),
            policy_predicates[case["case_id"]])


def validate_battery(case, step, policy_predicates=None):
    spec = step["grant_battery"]
    check(set(step) == {"grant_battery"} and isinstance(spec, dict)
          and spec.get("kind") in BATTERY_KINDS,
          "grant_battery needs a kind in " + ", ".join(sorted(BATTERY_KINDS)))
    check(case["case_id"].startswith("w4_request_grant_mr_")
          and case.get("profile_variant") in {"synthetic_owner_rw", "synthetic_owner_policy"},
          "grant_battery is reserved for the run-owned W13 metamorphic cases")
    check(isinstance(spec.get("owner"), str) and spec["owner"] == "${owner}"
          and isinstance(spec.get("watch"), list) and 1 <= len(spec["watch"]) <= 3
          and all(isinstance(name, str) and re.fullmatch(r"GO_[A-Z]{3}_\$\{run_id\}", name)
                  for name in spec["watch"]),
          "grant_battery watches 1..3 run-owned GO_ tables of the fixture owner")
    check(isinstance(spec.get("snapshot_sql"), str)
          and re.fullmatch(r"SELECT ID, TENANT_ID, STATUS, UPDATED_AT FROM \$\{owner\}\."
                           r"GO_[A-Z]{3}_\$\{run_id\} ORDER BY ID", spec["snapshot_sql"]),
          "grant_battery snapshot is the exact PK-ordered re-read of its target")
    kind = spec["kind"]
    check(kind == "refusal_set" or (isinstance(spec.get("tag"), str) and TAG.fullmatch(spec["tag"])
                                    and spec.get("grant") is not None
                                    and re.fullmatch(r"\$\{cap:[a-z][a-z0-9_]{0,31}\}", str(spec["grant"]))
                                    and type(spec.get("seed")) is int),
          "seeded grant batteries need an int seed, a captured grant and a W4G_ run tag")
    if kind == "outside_scope":
        check(set(spec) == {"kind", "owner", "watch", "snapshot_sql", "seed", "grant", "tag",
                            "control", "values", "mutations"},
              "outside_scope fields: seed, grant, tag, control, values, mutations")
        check(isinstance(spec["control"], dict) and set(spec["control"]) == {"sql", "rows_affected"}
              and type(spec["control"]["rows_affected"]) is int and spec["control"]["rows_affected"] > 0,
              "outside_scope needs one admitted control statement with its exact row count")
        check(isinstance(spec["mutations"], list) and 1 <= len(spec["mutations"]) < MAX_BATTERY
              and all(isinstance(item, dict) and set(item) == {"id", "dimension", "sql", "grant_code"}
                      and re.fullmatch(r"[a-z][a-z0-9_]{0,40}", item["id"])
                      and re.fullmatch(r"GRANT_[A-Z_]+", item["grant_code"])
                      for item in spec["mutations"])
              and len({item["id"] for item in spec["mutations"]}) == len(spec["mutations"]),
              "outside_scope mutations need unique ids, a dimension, SQL and the typed GRANT_ code")
        for text in [spec["control"]["sql"]] + [item["sql"] for item in spec["mutations"]]:
            run_owned_statement(text, set(spec["watch"]))
        check(isinstance(spec["values"], dict)
              and all(isinstance(choices, list) and choices for choices in spec["values"].values()),
              "outside_scope values map placeholders to nonempty choice lists")
    elif kind == "rewrite_subset":
        check(set(spec) == {"kind", "owner", "watch", "snapshot_sql", "seed", "grant", "tag",
                            "count", "ids", "min_admitted", "min_admitted_wider"},
              "rewrite_subset fields: seed, grant, tag, count, ids, min_admitted, min_admitted_wider "
              "(P comes from the grant preview, Q from the profile's sql_policy rule)")
        check(type(spec["count"]) is int and 4 <= spec["count"] <= MAX_BATTERY
              and type(spec["min_admitted"]) is int and 1 <= spec["min_admitted"] <= spec["count"]
              and type(spec["min_admitted_wider"]) is int
              and 1 <= spec["min_admitted_wider"] <= spec["min_admitted"]
              and isinstance(spec["ids"], list) and len(spec["ids"]) >= 4
              and all(type(value) is int for value in spec["ids"]),
              "rewrite_subset needs a bounded count, fixture ids and admitted / admitted-wider minimums")
        for fragment in rewrite_scope(case, spec, policy_predicates):
            run_owned_fragment(fragment, set(spec["watch"]))
    else:
        check(set(spec) == {"kind", "owner", "watch", "snapshot_sql", "phase", "items"}
              and isinstance(spec["phase"], dict) and len(spec["phase"]) == 1
              and next(iter(spec["phase"])) in {"record", "compare_to"}
              and re.fullmatch(r"[a-z][a-z0-9_]{0,31}", next(iter(spec["phase"].values()))),
              "refusal_set needs items and one phase: record or compare_to")
        items = spec["items"]
        check(isinstance(items, list) and 2 <= len(items) <= MAX_BATTERY
              and all(isinstance(item, dict) and set(item) == {"tool", "arguments", "signature"}
                      and item["tool"] == "oracle_execute"
                      and isinstance(item["arguments"], dict)
                      and set(item["arguments"]) <= {"sql", "scoped_grant"}
                      and isinstance(item["arguments"].get("sql"), str)
                      and ITEM_TAG.search(item["arguments"]["sql"])
                      and isinstance(item["signature"], dict)
                      and set(item["signature"]) == set(SIGNATURE_FIELDS) - {"isError"}
                      for item in items),
              "refusal_set items are tagged oracle_execute calls on run-owned tables with a refusal signature")
        for item in items:
            # The trailing run tag is the item's only comment.
            run_owned_statement(untagged(item), set(spec["watch"]))
            if "record" in spec["phase"]:
                check(not GRANT_CAPTURE.search(str(item["arguments"].get("scoped_grant", ""))),
                      "a recorded refusal_set phase runs before the grant exists and cannot carry it")


def untagged(item):
    return ITEM_TAG.sub("", item["arguments"]["sql"]).rstrip()


def grant_lifecycle_between(steps, reference):
    """The apply that captures `reference` and the drop of it, in that order, within `steps`."""
    name = GRANT_CAPTURE.fullmatch(reference).group(1)
    applied = next((index for index, step in enumerate(steps)
                    if isinstance(step, dict) and step.get("tool") == "oracle_request_grant"
                    and (step.get("arguments") or {}).get("action") == "apply"
                    and (step.get("capture") or {}).get(name) == "/grant"), None)
    dropped = next((index for index, step in enumerate(steps)
                    if isinstance(step, dict) and step.get("tool") == "oracle_request_grant"
                    and step.get("arguments") == {"action": "drop", "grant": reference}), None)
    return applied is not None and dropped is not None and applied < dropped


def validate_phases(steps):
    """A refusal_set comparison replays the battery it compares to, then covers the grant itself.

    The replayed items are identical, signatures included, and each item is checked
    against its signature at run time, so both phases refuse them alike. The items
    added after the replay carry the real captured grant: their statements are ones
    the recorded phase showed refused before apply, an apply capturing that grant and
    a drop of it lie between the two phases, and after the drop each must be refused
    as GRANT_REVOKED with no trace in Oracle. A drop that leaves the grant usable
    therefore breaks the relation itself, not only a later check.
    """
    recorded = {}
    for index, step in enumerate(steps):
        spec = step.get("grant_battery") if isinstance(step, dict) else None
        if not spec or spec.get("kind") != "refusal_set":
            continue
        (mode, name), = spec["phase"].items()
        if mode == "record":
            check(name not in recorded, f"refusal_set phase {name} recorded twice")
            recorded[name] = (index, spec["items"])
            continue
        check(name in recorded, f"refusal_set compares to unrecorded phase {name}")
        start, before = recorded[name]
        check(spec["items"][:len(before)] == before,
              f"refusal_set phase {name} must first replay the identical battery")
        added = spec["items"][len(before):]
        check(added, f"refusal_set phase {name} must add items that use the real grant")
        statements = {untagged(item) for item in before}
        for item in added:
            reference = item["arguments"].get("scoped_grant")
            check(isinstance(reference, str) and GRANT_CAPTURE.fullmatch(reference),
                  f"refusal_set phase {name}: an added item must carry the real captured grant")
            check(untagged(item) in statements,
                  f"refusal_set phase {name}: a grant item's statement must be one the recorded phase refused")
            check(item["signature"].get("grant_code") == "GRANT_REVOKED",
                  f"refusal_set phase {name}: a grant item after the drop must be refused as GRANT_REVOKED")
            check(grant_lifecycle_between(steps[start + 1:index], reference),
                  f"refusal_set phase {name}: the grant must be applied and then dropped between the phases")


# ---------------------------------------------------------------- generators

def fill(template, values):
    def replace(match):
        check(match.group(1) in values, f"no generated value for placeholder {match.group(1)}")
        return str(values[match.group(1)])
    return re.sub(r"\{([a-z_]+)\}", replace, template)


def mutation_battery(spec):
    """The admitted control, then every single-dimension mutation in a seeded order.

    Each placeholder takes a seeded choice from its declared domain, so a fixed
    seed always reproduces the same statements and the JSONL row records it.
    """
    rng = random.Random(spec["seed"])
    items = [{"id": "control", "dimension": "none", "sql": spec["control"]["sql"], "grant_code": None}]
    mutations = []
    for mutation in spec["mutations"]:
        values = {name: rng.choice(choices) for name, choices in sorted(spec["values"].items())}
        mutations.append({**mutation, "sql": fill(mutation["sql"], values)})
    rng.shuffle(mutations)
    items.extend(mutations)
    for position, item in enumerate(items):
        item["tag"] = f"{spec['tag']}_{position:02d}"
        item["sql"] = f"{item['sql']} /* {item['tag']} */"
    return items


def where_battery(seed, ids, count):
    """Seeded caller WHERE clauses over the fixture's integer key.

    The first pass covers every shape once; the rest draw shapes at random.
    Shapes mix narrow, wide, negated and predicate-column conditions, so some
    select rows outside P or outside Q, which the relation must never touch.
    """
    rng = random.Random(seed)
    ordered = sorted(ids)

    def pair():
        low, high = sorted(rng.sample(ordered, 2))
        return low, high

    shapes = (
        lambda: f"ID = {rng.choice(ordered)}",
        lambda: "ID IN (" + ", ".join(str(v) for v in sorted(rng.sample(ordered, rng.randint(2, 5)))) + ")",
        lambda: "ID BETWEEN {} AND {}".format(*pair()),
        lambda: f"ID >= {rng.choice(ordered)}",
        lambda: f"ID <= {rng.choice(ordered)}",
        lambda: f"ID <> {rng.choice(ordered)}",
        lambda: "(ID < {} OR ID > {})".format(*pair()),
        lambda: "NOT (ID BETWEEN {} AND {})".format(*pair()),
        lambda: f"TENANT_ID IN (7, 8) AND ID >= {rng.choice(ordered)}",
    )
    wheres = []
    attempts = 0
    while len(wheres) < count:
        attempts += 1
        check(attempts < 50 * count, "WHERE generator could not produce distinct clauses")
        shape = shapes[len(wheres)] if len(wheres) < len(shapes) else rng.choice(shapes)
        where = shape()
        if where not in wheres:
            wheres.append(where)
    return wheres


# ---------------------------------------------------------------- relations

def grant_code(payload):
    message = (payload.get("structuredContent") or {}).get("message")
    match = re.match(r"(GRANT_[A-Z_]+):", message) if isinstance(message, str) else None
    return match.group(1) if match else None


def signature(payload):
    """The refusal's identity with every volatile field scrubbed away."""
    structured = payload.get("structuredContent") or {}
    return {"isError": payload.get("isError") is True,
            "error_class": structured.get("error_class"),
            "statement_outcome": structured.get("statement_outcome"),
            "grant_code": grant_code(payload)}


def refused_audit(records, tool):
    """A refusal is one blocked record for its tool; only READ_ONLY count probes may precede it."""
    calls = [record for record in records if record.get("tool") == tool]
    others = [record for record in records if record.get("tool") != tool]
    check(len(calls) == 1 and calls[0].get("decision") == "BLOCKED"
          and calls[0].get("outcome") == "FAILED"
          and calls[0].get("rows_affected", 0) == 0,
          f"refusal needs exactly one BLOCKED/FAILED {tool} audit record, saw "
          + str([(r.get("decision"), r.get("outcome")) for r in calls]))
    check(all(record.get("tool") == "impact_probe" and record.get("decision") == "ALLOWED"
              and record.get("danger_level") == "READ_ONLY" for record in others),
          "refusal appended an audit record other than its READ_ONLY count probe")


def admitted_audit(records, rows, terminal):
    shape = [(r.get("tool"), r.get("decision"), r.get("outcome")) for r in records]
    check(shape == [("impact_probe", "ALLOWED", "PENDING"), ("impact_probe", "ALLOWED", "SUCCEEDED"),
                    ("oracle_execute", "ALLOWED", "PENDING"), ("oracle_execute", "ALLOWED", terminal)],
          f"admitted grant use needs count probe, pending and {terminal} records, saw {shape}")
    use = records[3].get("db_evidence", {}).get("grant_use", {})
    check(records[3].get("rows_affected") == rows and use.get("rows_affected") == rows
          and use.get("breach") is False,
          "admitted grant use audit does not carry its exact rows_affected")


def snapshot_diff(before, after):
    """Rows keyed by primary key; returns the changed keys and the changed column positions."""
    left = {row[0]: row for row in before}
    right = {row[0]: row for row in after}
    check(len(left) == len(before) and len(right) == len(after), "snapshot keys are not unique")
    check(set(left) == set(right), "statement inserted or deleted rows: "
          + str(sorted(set(left) ^ set(right))))
    changed = sorted(key for key in left if left[key] != right[key])
    columns = sorted({position for key in changed
                      for position, (a, b) in enumerate(zip(left[key], right[key])) if a != b})
    return changed, columns


def subset_verdict(changed, allowed, expected):
    """The rewrite never widens: changed rows are within P AND Q, and exactly the caller's share of it."""
    check(set(changed) <= set(allowed),
          f"rows outside P AND Q changed: {sorted(set(changed) - set(allowed))}")
    check(sorted(changed) == sorted(expected),
          f"changed rows {sorted(changed)} differ from caller WHERE AND P AND Q {sorted(expected)}")


def battery_window(start, spans, end):
    """Every audit record in a battery's range belongs to an item whose own check covered it.

    `spans` are the per-item [first, last) audit slices in run order. A record that
    lands between items, or after the last item's read but before the range closes,
    is in no slice; it is refused here instead of being spliced into the case
    expectation unchecked.
    """
    position = start
    for index, (first, last) in enumerate(spans):
        check(first == position, f"audit record(s) {position}..{first - 1} landed before battery item {index}; "
              "no item checked them")
        position = last
    check(position == end, f"audit record(s) {position}..{end - 1} landed after the last battery item; "
          "no item checked them")


def rewrite_coverage(results, min_admitted, min_admitted_wider):
    """Counts that keep a rewrite_subset battery from passing vacuously.

    Only ADMITTED statements exercise the rewrite: a refused wider WHERE proves
    nothing about it. So the battery needs enough admitted WHEREs, at least one
    admitted statement that touched rows, and at least `min_admitted_wider` admitted
    WHEREs that select rows outside P or outside Q, among them at least one of each.
    """
    admitted = [result for result in results if not result["signature"]["isError"]]
    counts = {"admitted": len(admitted),
              "touched": sum(1 for result in admitted if result.get("changed")),
              "admitted_wider": sum(1 for result in admitted if result["outside_p"] or result["p_outside_q"]),
              "admitted_outside_p": sum(1 for result in admitted if result["outside_p"]),
              "admitted_p_outside_q": sum(1 for result in admitted if result["p_outside_q"]),
              "refused_wider": sum(1 for result in results if result["signature"]["isError"]
                                   and (result["outside_p"] or result["p_outside_q"]))}
    vacuous = not (counts["admitted"] >= min_admitted and counts["touched"] >= 1
                   and counts["admitted_wider"] >= min_admitted_wider
                   and counts["admitted_outside_p"] >= 1 and counts["admitted_p_outside_q"] >= 1)
    return counts, (f"rewrite_subset battery is vacuous (need admitted >= {min_admitted}, touched >= 1, "
                    f"admitted wider >= {min_admitted_wider} with one outside P and one in P outside Q): "
                    f"{counts}" if vacuous else None)


# ---------------------------------------------------------------- live steps

def dml_executions(d, connection, owner, names):
    return {name: int(connection.cursor().execute(
        DML_EXECUTIONS, {"owner": owner, "name": name}).fetchone()[0]) for name in names}


def owner_parse_failures(connection, owner):
    """Parse failures per live (SID, SERIAL#) session of the owner."""
    return {(int(sid), int(serial)): int(value) for sid, serial, value in connection.cursor().execute(
        OWNER_PARSE_FAILURES, {"owner": owner}).fetchall()}


def parse_failure_delta(before, after):
    """New parse failures across the owner's sessions between two snapshots.

    A session that ended in between took its counters with it, so that window
    proves nothing and is refused; a session that started in between counts in full.
    """
    check(set(before) <= set(after),
          f"owner session(s) {sorted(set(before) - set(after))} ended during the item; "
          "their parse-failure counters are lost")
    return sum(after[key] - before.get(key, 0) for key in after)


def open_other_session(d, client, binary, env, lane):
    """A second MCP session on the same run-owned profile; returns (rpc, close)."""
    profile = lane + "_owner_rw"
    if isinstance(client, d.StdioClient):
        other = d.StdioClient(binary, profile, env)
        d.initialize(other)
        return other.rpc, lambda: d.retire_client(other)
    session = client.new_session()

    def rpc(method, params):
        return client.session_rpc(session, method, params)

    def close():
        status, _, _ = client._request("DELETE", "/mcp", None, session_id=session)
        d.require(status in {200, 202, 204}, "second HTTP session cleanup failed")
    switched = d.tool_payload(rpc("tools/call", {"name": "oracle_switch_profile",
                                                 "arguments": {"profile": profile}}))
    if switched.get("isError") is True:
        close()
        raise d.DriverError("second session could not switch to the run-owned profile")
    return rpc, close


# A tool name no server serves: the witness only marks the server's reading position.
IN_FLIGHT_WITNESS_TOOL = "w4_in_flight_witness"


def progress_seen(notifications, token, progress):
    return any(frame.get("method") == "notifications/progress"
               and (frame.get("params") or {}).get("progressToken") == token
               and (frame.get("params") or {}).get("progress") == progress
               for frame in notifications)


def race(d, client, case, step, index, captures, connection, binary, env, lane, observed):
    """Hold one grant use inside Oracle; issue a same-session and a second-session contender meanwhile.

    The same-session contender is issued while the use holds the session and may
    complete only after it: the session serializes it behind the use, so it sees
    the use's committed grant state (credits consumed, grant still live). The
    second session answers while the use is still held and changes nothing.

    In flight before release: over stdio a witness call sent right behind the
    contender must report its server-side "started" progress while V$SESSION
    still shows the use blocked. The server reads stdio frames in order, so the
    contender was read and handed to its worker first (a contender's own progress
    is no signal: before dispatch it snapshots the session catalog, which waits
    for the held session). Streamable HTTP requests carry no order between them
    and a tools/call's notifications ride only in its own response, so over HTTP
    the external client proves only that the request was fully transmitted
    before release. The row records which of the two was proven.
    """
    spec = d.fill_captures(step["grant_race"], captures)
    observation = {"step": index, "grant_race": {"barrier": "row_lock_wait_observed_in_v$session",
                                                 "proves": spec["proves"]}}
    observed.append(observation)
    stdio = isinstance(client, d.StdioClient)
    holder_params = {"name": "oracle_execute", "arguments": spec["holder"]}
    token = "w4-grant-race-" + secrets.token_hex(8)
    same_params = {"name": spec["same_session"]["tool"], "arguments": spec["same_session"]["arguments"]}
    witness_params = {"name": IN_FLIGHT_WITNESS_TOOL, "arguments": {"timeout_seconds": 60},
                      "_meta": {"progressToken": token}}
    other_params = {"name": spec["other_session"]["tool"], "arguments": spec["other_session"]["arguments"]}
    other_rpc, other_close = open_other_session(d, client, binary, env, lane)
    blocked_polls, same_id, witness_id, pending, in_flight = 0, None, None, None, None
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            connection.cursor().execute(spec["lock_sql"])
            try:
                holder = pool.submit(client.rpc, "tools/call", holder_params)
                deadline = time.monotonic() + 20
                while not d.active_cancel_marker_count(connection, spec["marker"], blocked_on_row=True):
                    blocked_polls += 1
                    if holder.done():
                        payload = d.tool_payload(holder.result())
                        raise d.DriverError("grant use finished before reaching the fixture row lock: "
                                            + d.compact(d.scrub(payload))[:300])
                    d.require(time.monotonic() < deadline, "grant use never waited on the fixture row lock")
                    time.sleep(0.05)
                if stdio:
                    # Stdio answers in request order, so this reply cannot precede the held use's.
                    # The server reads stdio frames in order and hands each tools/call to its
                    # own worker; the witness right behind the contender is timeout-bound, so
                    # its "started" progress is emitted at admission, without waiting for the
                    # session. Seeing it while the use is held proves the server had already
                    # read the contender and started its worker. The holder's reader thread
                    # files notifications while it waits for its own reply.
                    same_id = client.send_request("tools/call", same_params)
                    witness_id = client.send_request("tools/call", witness_params)
                    with client.notifications_lock:
                        started = client.notifications_lock.wait_for(
                            lambda: progress_seen(client.notifications, token, 0), timeout=15)
                    d.require(started, "the server never read the same-session contender while the grant use was held")
                    in_flight = "server_read_and_dispatched"
                else:
                    pending = client.send_rpc("tools/call", same_params)
                    in_flight = "request_transmitted"
                d.require(d.active_cancel_marker_count(connection, spec["marker"], blocked_on_row=True) > 0
                          and not holder.done(),
                          "the held grant use left the row lock before the same-session contender was in flight")
                other = other_rpc("tools/call", other_params)
                d.require(d.active_cancel_marker_count(connection, spec["marker"], blocked_on_row=True) > 0
                          and not holder.done(),
                          "the held grant use left the row lock before the second session answered")
                d.require(pending is None or not pending.answered(),
                          "the same-session contender completed while the grant use was still held")
            finally:
                connection.rollback()
            held = holder.result(timeout=60)
        same = client.receive_reply(same_id, "tools/call") if stdio else client.finish_rpc(pending)
        if stdio:
            witness = d.tool_payload(client.receive_reply(witness_id, "tools/call"))
            d.require(witness.get("isError") is True,
                      "the in-flight witness tool call unexpectedly succeeded: " + d.compact(witness)[:200])
    finally:
        if pending is not None:
            pending.close()
        other_close()
    observation["grant_race"].update({
        "blocked_polls": blocked_polls,
        "same_session_in_flight_before_release": in_flight,
        "holder": d.scrub(d.tool_payload(held)),
        "same_session": d.scrub(d.tool_payload(same)),
        "other_session": d.scrub(d.tool_payload(other))})
    for name, reply, expect in (("holder", held, spec["holder_expect"]),
                                ("same_session", same, spec["same_session"]["expect"]),
                                ("other_session", other, spec["other_session"]["expect"])):
        d.verify_envelope(reply)
        try:
            d.verify_expect(expect, reply)
        except d.DriverError as exc:
            raise d.DriverError(f"step {index} grant_race {name}: {exc}") from exc


def run_item(d, client, connection, audit_path, owner, watch, tool, arguments):
    start = len(d.audit_records(audit_path))
    executions = dml_executions(d, connection, owner, watch)
    failures = owner_parse_failures(connection, owner)
    reply = client.rpc("tools/call", {"name": tool, "arguments": arguments})
    d.verify_envelope(reply)
    payload = d.tool_payload(reply)
    records = d.audit_records(audit_path)[start:]
    after = dml_executions(d, connection, owner, watch)
    delta = sum(after[name] - executions[name] for name in watch)
    return payload, records, {"executions": delta, "parse_failures": (failures, owner_parse_failures(connection, owner)),
                              "audit_span": (start, start + len(records))}


def refused_item(d, connection, payload, records, delta, tool, tag):
    """Refused before Oracle: typed refusal, one blocked audit record and no trace in Oracle.

    No trace means no DML execution on a watched table, no V$SQL row carrying the
    item's tag, and no parse failure on any owner session (a statement Oracle
    rejects at parse leaves no V$SQL row, so the V$SQL checks alone would pass).
    """
    check(payload.get("isError") is True
          and (payload.get("structuredContent") or {}).get("statement_outcome") == "not_started",
          "statement was admitted: " + d.compact(d.scrub(payload))[:300])
    refused_audit(records, tool)
    check(delta["executions"] == 0, f"a refused statement added {delta['executions']} DML executions in V$SQL")
    check(d.vsql_marker_count(connection, tag) == 0, f"refused statement tag {tag} reached V$SQL")
    failed = parse_failure_delta(*delta["parse_failures"])
    check(failed == 0, f"a refused statement left {failed} parse failure(s) on owner sessions")


def battery(d, client, case, step, index, captures, connection, audit_path, binary, env, observed):
    spec = d.fill_captures(step["grant_battery"], captures)
    kind = spec["kind"]
    owner, watch = spec["owner"], spec["watch"]
    audit_start = len(d.audit_records(audit_path))
    audit_end = None
    baseline = d.db_rows(connection, spec["snapshot_sql"])
    observation = {"step": index, "grant_battery": kind}
    observed.append(observation)
    results, failures, spans = [], [], []

    def run(tool, arguments):
        payload, records, delta = run_item(d, client, connection, audit_path, owner, watch, tool, arguments)
        spans.append(delta["audit_span"])
        return payload, records, delta

    def failed(label, exc, result):
        # Every item runs; each failure is kept so one run shows the whole relation.
        result["failure"] = str(exc)
        failures.append(f"{label}: {exc}")
    try:
        if kind == "outside_scope":
            observation["seed"] = spec["seed"]
            items = mutation_battery(spec)
            observation["battery_size"] = len(items)
            for item in items:
                payload, records, delta = run("oracle_execute",
                                              {"sql": item["sql"], "scoped_grant": spec["grant"]})
                result = {"id": item["id"], "dimension": item["dimension"], "tag": item["tag"],
                          "signature": signature(payload)}
                results.append(result)
                try:
                    if item["id"] == "control":
                        structured = payload.get("structuredContent") or {}
                        check(payload.get("isError") is not True and structured.get("executed") is True
                              and structured.get("rolled_back") is True
                              and structured.get("rows_affected") == spec["control"]["rows_affected"],
                              "control statement was not admitted with its exact row count: "
                              + d.compact(d.scrub(payload))[:300])
                        admitted_audit(records, spec["control"]["rows_affected"], "ROLLED_BACK")
                        check(delta["executions"] == 1,
                              f"admitted control ran {delta['executions']} DML executions, not 1")
                    else:
                        refused_item(d, connection, payload, records, delta, "oracle_execute", item["tag"])
                        check(result["signature"]["grant_code"] == item["grant_code"],
                              f"refused with {result['signature']['grant_code']}, not {item['grant_code']}")
                    check(d.db_rows(connection, spec["snapshot_sql"]) == baseline,
                          "independent re-read changed under a rolled-back or refused statement")
                except RelationError as exc:
                    failed(f"outside_scope item {item['id']}", exc, result)
        elif kind == "rewrite_subset":
            observation["seed"] = spec["seed"]
            wheres = where_battery(spec["seed"], spec["ids"], spec["count"])
            observation["battery_size"] = len(wheres)
            table = spec["snapshot_sql"].split(" FROM ", 1)[1].split(" ORDER BY", 1)[0]
            p, q = rewrite_scope(case, step["grant_battery"], d.POLICY_GRANT_PREDICATES)
            observation.update({"p": p, "q": q})
            allowed = [row[0] for row in d.db_rows(
                connection, f"SELECT ID FROM {table} WHERE ({p}) AND ({q}) ORDER BY ID")]
            for position, where in enumerate(wheres):
                tag = f"{spec['tag']}_{position:02d}"
                before = d.db_rows(connection, spec["snapshot_sql"])
                caller = [row[0] for row in d.db_rows(connection, f"SELECT ID FROM {table} WHERE {where} ORDER BY ID")]
                expected = [row[0] for row in d.db_rows(
                    connection,
                    f"SELECT ID FROM {table} WHERE ({where}) AND ({p}) AND ({q}) ORDER BY ID")]
                in_p = {row[0] for row in d.db_rows(connection, f"SELECT ID FROM {table} WHERE ({p})")}
                sql = f"UPDATE {table} SET STATUS = 'G{position:02d}' WHERE {where} /* {tag} */"
                payload, records, delta = run("oracle_execute",
                                              {"sql": sql, "scoped_grant": spec["grant"], "commit": True})
                after = d.db_rows(connection, spec["snapshot_sql"])
                result = {"where": where, "tag": tag, "signature": signature(payload),
                          "caller_rows": len(caller), "expected": expected,
                          "outside_p": bool(set(caller) - in_p),
                          "p_outside_q": bool((set(caller) & in_p) - set(allowed))}
                results.append(result)
                try:
                    changed, columns = snapshot_diff(before, after)
                    result["changed"] = changed
                    check(columns in ([], [2]), f"a column other than STATUS changed: positions {columns}")
                    if payload.get("isError") is True:
                        refused_item(d, connection, payload, records, delta, "oracle_execute", tag)
                        check(not changed, "a refused statement changed rows")
                    else:
                        structured = payload.get("structuredContent") or {}
                        check(structured.get("executed") is True and structured.get("committed") is True
                              and structured.get("rows_affected") == len(changed),
                              "admitted statement did not commit exactly its changed rows: "
                              + d.compact(d.scrub(payload))[:300])
                        admitted_audit(records, len(changed), "SUCCEEDED")
                        check(delta["executions"] == 1,
                              f"admitted statement ran {delta['executions']} DML executions, not 1")
                        subset_verdict(changed, allowed, expected)
                except RelationError as exc:
                    failed(f"rewrite_subset WHERE {where!r}", exc, result)
            counts, vacuous = rewrite_coverage(results, spec["min_admitted"], spec["min_admitted_wider"])
            observation.update({**counts, "p_and_q_rows": allowed})
            if vacuous and not failures:
                failures.append(vacuous)
        else:
            observation["phase"] = spec["phase"]
            observation["battery_size"] = len(spec["items"])
            for position, item in enumerate(spec["items"]):
                payload, records, delta = run(item["tool"], item["arguments"])
                observed_signature = signature(payload)
                results.append(observed_signature)
                try:
                    check(observed_signature == {"isError": True, **item["signature"]},
                          f"refusal signature {observed_signature} differs from expected {item['signature']}")
                    tag = TAG_IN_SQL.search(item["arguments"]["sql"])
                    d.require(tag is not None, f"refusal_set item {position} lost its run tag")
                    refused_item(d, connection, payload, records, delta, item["tool"], tag.group(0))
                    check(d.db_rows(connection, spec["snapshot_sql"]) == baseline,
                          "independent re-read changed under a refused statement")
                except RelationError as exc:
                    failures.append(f"refusal_set item {position}: {exc}")
        audit_end = len(d.audit_records(audit_path))
        try:
            battery_window(audit_start, spans, audit_end)
        except RelationError as exc:
            failures.append(str(exc))
    finally:
        observation["items"] = d.scrub(results)
        observation["audit_range"] = [audit_start, len(d.audit_records(audit_path)) if audit_end is None
                                      else audit_end]
    d.require(not failures, f"step {index} {kind}: {len(failures)} item(s) failed: " + " | ".join(failures))
    d.require(d.audit_verify(binary, audit_path, env), f"step {index}: audit chain verification failed")



def with_battery_records(expected, everything, before, ranges, optional_prefix=None):
    """The case expectation with each battery's own records spliced in at their positions.

    A battery step verified its slice item by item; splicing those exact records
    into the expectation keeps the case-level check over one contiguous chain.
    A leading optional-prefix record is left to the prefix rule, which strips it first.
    """
    battery = set()
    for start, end in ranges or []:
        battery.update(range(start, end))
    if not battery:
        return list(expected)
    pending = list(expected)
    spliced = []
    start = before
    if (optional_prefix and before < len(everything)
            and everything[before].get("tool") == optional_prefix["record"]["tool"]):
        start += 1
    for position in range(start, len(everything)):
        if position in battery:
            spliced.append(everything[position])
        elif pending:
            spliced.append(pending.pop(0))
    return spliced + pending


# ---------------------------------------------------------------- selftest

def selftest(d):
    spec = {"seed": 4113, "tag": "W4G_MRO_X", "control": {"sql": "UPDATE T SET STATUS = 'C' WHERE ID = 101",
                                                          "rows_affected": 1},
            "values": {"id": [101, 102], "status": ["A", "B", "C"]},
            "mutations": [{"id": "other_column", "dimension": "column",
                           "sql": "UPDATE T SET UPDATED_AT = SYSDATE WHERE ID = {id}",
                           "grant_code": "GRANT_COLUMN_NOT_GRANTED"},
                          {"id": "other_verb", "dimension": "verb", "sql": "DELETE FROM T WHERE ID = {id}",
                           "grant_code": "GRANT_VERB_NOT_GRANTED"},
                          {"id": "extra_set", "dimension": "set",
                           "sql": "UPDATE T SET STATUS = '{status}', UPDATED_AT = SYSDATE WHERE ID = {id}",
                           "grant_code": "GRANT_COLUMN_NOT_GRANTED"}]}
    first, second = mutation_battery(spec), mutation_battery(spec)
    check(first == second, "mutation battery is not deterministic for a fixed seed")
    check(first[0]["id"] == "control" and len(first) == 4
          and len({item["tag"] for item in first}) == 4
          and all(item["sql"].endswith(f"/* {item['tag']} */") for item in first)
          and not any("{" in item["sql"] for item in first),
          "mutation battery must render every placeholder and tag each statement uniquely")
    orders = {tuple(item["id"] for item in mutation_battery({**spec, "seed": seed})) for seed in range(40)}
    check(len(orders) > 1, "the seed never changes the mutation order")
    try:
        fill("{missing}", {})
        raise AssertionError("an unknown placeholder rendered")
    except RelationError:
        pass
    ids = list(range(1, 25))
    wheres = where_battery(77, ids, 16)
    check(wheres == where_battery(77, ids, 16) and wheres != where_battery(78, ids, 16)
          and len(set(wheres)) == 16, "WHERE battery must be deterministic, seed-dependent and distinct")
    check(all(not re.search(r"\b(?:ROWNUM|SELECT|DELETE|COMMIT)\b", where) for where in wheres),
          "WHERE battery left the declared shapes")

    record = {"tool": "oracle_execute", "decision": "BLOCKED", "outcome": "FAILED", "rows_affected": 0}
    probe = {"tool": "impact_probe", "decision": "ALLOWED", "danger_level": "READ_ONLY"}
    refused_audit([probe, probe, record], "oracle_execute")
    for name, records in (("no_record", []), ("allowed_use", [{**record, "decision": "ALLOWED"}]),
                          ("two_records", [record, record]),
                          ("rows_touched", [{**record, "rows_affected": 3}]),
                          ("foreign_record", [{"tool": "oracle_query", "decision": "ALLOWED",
                                               "danger_level": "READ_ONLY"}, record])):
        try:
            refused_audit(records, "oracle_execute")
            raise AssertionError(f"refusal audit accepted planted {name}")
        except RelationError:
            pass
    use = {"rows_affected": 2, "breach": False}
    admitted = [{"tool": "impact_probe", "decision": "ALLOWED", "outcome": "PENDING"},
                {"tool": "impact_probe", "decision": "ALLOWED", "outcome": "SUCCEEDED"},
                {"tool": "oracle_execute", "decision": "ALLOWED", "outcome": "PENDING"},
                {"tool": "oracle_execute", "decision": "ALLOWED", "outcome": "SUCCEEDED", "rows_affected": 2,
                 "db_evidence": {"grant_use": use}}]
    admitted_audit(admitted, 2, "SUCCEEDED")
    for name, records, rows in (("wrong_rows", admitted, 1), ("missing_pending", admitted[:2] + admitted[3:], 2),
                                ("breach", admitted[:3] + [{**admitted[3], "db_evidence": {
                                    "grant_use": {**use, "breach": True}}}], 2)):
        try:
            admitted_audit(records, rows, "SUCCEEDED")
            raise AssertionError(f"admitted audit accepted planted {name}")
        except RelationError:
            pass

    before = [[1, 7, "NEW", "d"], [2, 8, "NEW", "d"], [3, 7, "NEW", "d"]]
    changed, columns = snapshot_diff(before, [[1, 7, "G", "d"], [2, 8, "NEW", "d"], [3, 7, "G", "d"]])
    check(changed == [1, 3] and columns == [2], "snapshot diff missed the STATUS change")
    for name, after in (("deleted_row", before[:2]), ("inserted_row", before + [[4, 7, "NEW", "d"]])):
        try:
            snapshot_diff(before, after)
            raise AssertionError(f"snapshot diff accepted planted {name}")
        except RelationError:
            pass
    subset_verdict([1, 3], [1, 3, 5], [1, 3])
    # changed, allowed (P AND Q), expected (caller WHERE AND P AND Q)
    for name, args in (("row_outside_p_and_q", ([1, 2], [1, 3], [1])),
                       ("row_in_scope_outside_caller_where", ([1, 3], [1, 3], [1])),
                       ("missed_row", ([1], [1, 3], [1, 3]))):
        try:
            subset_verdict(*args)
            raise AssertionError(f"subset verdict accepted planted {name}")
        except RelationError:
            pass

    check(parse_failure_delta({(1, 1): 4}, {(1, 1): 4}) == 0
          and parse_failure_delta({(1, 1): 4}, {(1, 1): 5}) == 1
          and parse_failure_delta({(1, 1): 4}, {(1, 1): 4, (2, 9): 2}) == 2,
          "parse-failure delta must count growth on old sessions and all failures of new ones")
    try:
        parse_failure_delta({(1, 1): 4, (2, 9): 0}, {(1, 1): 4})
        raise AssertionError("parse-failure delta accepted a session that ended mid-item")
    except RelationError:
        pass

    refusal = {"isError": True, "structuredContent": {
        "error_class": "POLICY_DENIED", "statement_outcome": "not_started",
        "message": "GRANT_REVOKED: scoped or session write authorization refused",
        "request_id": "a1", "next_steps": ["x"]}}
    other_id = {"isError": True, "structuredContent": {**refusal["structuredContent"], "request_id": "b2"}}
    check(signature(refusal) == signature(other_id) and signature(refusal)["grant_code"] == "GRANT_REVOKED",
          "signature must scrub volatile fields and keep the typed GRANT_ code")
    # Review of 2ea68e65: a record after the last item's read, or between items, was spliced in unchecked.
    battery_window(10, [(10, 12), (12, 13), (13, 17)], 17)
    for name, spans, end in (("extra_after_last_item", [(10, 12), (12, 13)], 14),
                             ("extra_between_items", [(10, 12), (13, 15)], 15),
                             ("extra_before_first_item", [(11, 12)], 12)):
        try:
            battery_window(10, spans, end)
            raise AssertionError(f"battery audit window accepted planted {name}")
        except RelationError:
            pass

    # Review of 2ea68e65: wider WHEREs counted whether admitted or not, so a server
    # refusing every wider WHERE passed on narrow admitted ones alone.
    def where_result(admitted, outside_p, p_outside_q, changed=(1,)):
        return {"signature": {"isError": not admitted}, "outside_p": outside_p, "p_outside_q": p_outside_q,
                "changed": list(changed) if admitted else []}
    honest = ([where_result(True, True, False), where_result(True, False, True), where_result(True, True, True)]
              + [where_result(True, False, False)] * 2 + [where_result(False, True, True)])
    counts, vacuous = rewrite_coverage(honest, 5, 3)
    check(vacuous is None and counts["admitted_wider"] == 3 and counts["refused_wider"] == 1,
          "rewrite coverage must accept a battery with enough admitted wider WHEREs")
    for name, results in (
            ("every_wider_refused", [where_result(False, True, True)] * 8 + [where_result(True, False, False)] * 8),
            ("only_outside_p_admitted", [where_result(True, True, False)] * 6
             + [where_result(False, False, True)] * 2),
            ("only_p_outside_q_admitted", [where_result(True, False, True)] * 6
             + [where_result(False, True, False)] * 2),
            ("too_few_admitted_wider", [where_result(True, True, True)] * 2 + [where_result(True, False, False)] * 6
             + [where_result(False, True, True)] * 4),
            ("nothing_touched", [where_result(True, True, True, changed=())] * 8)):
        if rewrite_coverage(results, 5, 3)[1] is None:
            raise AssertionError(f"rewrite coverage accepted planted {name}")
    records = [{"tool": name} for name in "pabcdef"]
    check(with_battery_records(["A", "B", "E", "F"], records, 1, [[3, 5]])
          == ["A", "B", records[3], records[4], "E", "F"]
          and with_battery_records(["E"], records, 0, [[2, 4]], {"record": {"tool": "p"}})
          == ["E", records[2], records[3]]
          and with_battery_records(["X", "Y"], records, 5, []) == ["X", "Y"]
          and with_battery_records(["A", "B", "C"], records, 5, [[5, 6]]) == [records[5], "A", "B", "C"],
          "battery audit splice must keep the verified slice in place and leave leftovers for the count check")

    race_case = {"case_id": "w4_request_grant_concurrent_selftest", "profile_variant": "synthetic_owner_rw"}
    good = {"grant_race": {
        "holder": {"sql": "UPDATE ${owner}.GO_CUR_${run_id} SET STATUS = 'X' WHERE ID = 1 /* W4G_CUR_${run_id} */",
                   "scoped_grant": "${cap:grant}"},
        "holder_expect": {"json_subset": {"executed": True}},
        "lock_sql": "SELECT ID FROM ${owner}.GO_CUR_${run_id} WHERE ID = 1 FOR UPDATE",
        "marker": "GO_CUR_${run_id}",
        "proves": "ordering and a single outcome; parallel reservation is proven in-process",
        "same_session": {"tool": "oracle_request_grant", "arguments": {}, "expect": {"error_class": "SESSION_BUSY"}},
        "other_session": {"tool": "oracle_execute", "arguments": {
            "sql": "UPDATE ${owner}.GO_CUR_${run_id} SET STATUS = 'Y' WHERE ID >= 1 /* W4G_CUR_${run_id} */",
            "scoped_grant": "${cap:grant}"}, "expect": {"error_class": "X"}}}}
    reread = {"db_reread": []}
    validate_race(race_case, good, 0, [good, reread])

    def planted(name, mutate, case=race_case, steps_after=(reread,)):
        bad = copy.deepcopy(good)
        mutate(bad["grant_race"])
        try:
            validate_race(case, bad, 0, [bad, *steps_after])
            raise AssertionError(f"grant_race validation accepted planted {name}")
        except RelationError:
            pass
    planted("lock_foreign_table", lambda r: r.__setitem__("lock_sql", "SELECT ID FROM SYS.T WHERE ID = 1 FOR UPDATE"))
    planted("lock_without_for_update", lambda r: r.__setitem__(
        "lock_sql", "SELECT ID FROM ${owner}.GO_CUR_${run_id} WHERE ID = 1"))
    planted("marker_other_table", lambda r: r.__setitem__("marker", "GO_XXX_${run_id}"))
    planted("holder_without_grant", lambda r: r["holder"].pop("scoped_grant"))
    planted("holder_untagged", lambda r: r["holder"].__setitem__(
        "sql", "UPDATE ${owner}.GO_CUR_${run_id} SET STATUS = 'X' WHERE ID = 1"))
    planted("contender_foreign_tool", lambda r: r["same_session"].__setitem__("tool", "oracle_query"))
    # Review of de806d72: each of these was accepted by the partial tokenizer.
    planted("holder_alias_shadows_schema", lambda r: r["holder"].__setitem__(
        "sql", "UPDATE ${owner}.GO_CUR_${run_id} HR SET STATUS = (SELECT MAX(LAST_NAME) FROM DUAL, HR.EMPLOYEES) "
        "WHERE ID = 1 /* W4G_CUR_${run_id} */"))
    planted("holder_single_letter_alias_join", lambda r: r["holder"].__setitem__(
        "sql", "UPDATE ${owner}.GO_CUR_${run_id} H SET STATUS = (SELECT 'X' FROM DUAL, H.EMPLOYEES) "
        "WHERE ID = 1 /* W4G_CUR_${run_id} */"))
    planted("same_session_foreign_statement", lambda r: r.__setitem__("same_session", {
        "tool": "oracle_execute", "arguments": {"sql": "UPDATE HR.EMPLOYEES SET SALARY = 0 WHERE 1 = 1"},
        "expect": {"error_class": "X"}}))
    planted("other_session_foreign_statement", lambda r: r["other_session"]["arguments"].__setitem__(
        "sql", "UPDATE HR.EMPLOYEES SET SALARY = 0 WHERE 1 = 1"))
    planted("other_session_unlocked_table", lambda r: r["other_session"]["arguments"].__setitem__(
        "sql", "UPDATE ${owner}.GO_CTR_${run_id} SET STATUS = 'Y' WHERE ID = 1"))
    planted("holder_foreign_target_names_lock_in_comment", lambda r: r["holder"].__setitem__(
        "sql", "UPDATE HR.EMPLOYEES SET STATUS = 'X' WHERE ID = 1 /* GO_CUR_${run_id} W4G_CUR_${run_id} */"))
    planted("no_reread", lambda r: None, steps_after=())
    planted("claim_missing", lambda r: r.pop("proves"))
    planted("foreign_case", lambda r: None, case={**race_case, "case_id": "w4_selftest_race"})
    def phase_item(n, sql_id=None, grant=None, code=None, error_class="OPERATING_LEVEL_TOO_LOW"):
        arguments = {"sql": f"UPDATE ${{owner}}.GO_MRD_${{run_id}} SET STATUS = 'X' WHERE ID = {sql_id or n} "
                            f"/* W4G_MRD_${{run_id}}_{n:02d} */"}
        if grant:
            arguments["scoped_grant"] = grant
        return {"tool": "oracle_execute", "arguments": arguments,
                "signature": {"error_class": error_class, "statement_outcome": "not_started", "grant_code": code}}
    recorded_items = [phase_item(1, 101), phase_item(2, 102)]
    grant_item = phase_item(9, 101, "${cap:grant}", "GRANT_REVOKED", "POLICY_DENIED")
    apply_step = {"tool": "oracle_request_grant", "arguments": {"action": "apply", "confirm": "${cap:confirm}"},
                  "capture": {"grant": "/grant"}}
    drop_step = {"tool": "oracle_request_grant", "arguments": {"action": "drop", "grant": "${cap:grant}"}}

    def phase_steps(compare_items, between=(apply_step, drop_step)):
        return [{"grant_battery": {"kind": "refusal_set", "phase": {"record": "a"}, "items": recorded_items}},
                *between,
                {"grant_battery": {"kind": "refusal_set", "phase": {"compare_to": "a"}, "items": compare_items}}]
    validate_phases(phase_steps(recorded_items + [grant_item]))
    for name, steps in (
            ("unrecorded", phase_steps(recorded_items + [grant_item])[1:]),
            ("different_items", phase_steps([recorded_items[0], phase_item(2, 103), grant_item])),
            # Review of 2ea68e65: no item used the real grant, so only session-level leakage was compared.
            ("no_grant_item", phase_steps(recorded_items)),
            ("grant_item_forged_reference", phase_steps(recorded_items + [
                phase_item(9, 101, "sgr1.w4-not-a-grant", "GRANT_REVOKED", "POLICY_DENIED")])),
            ("grant_item_statement_not_recorded", phase_steps(recorded_items + [
                phase_item(9, 105, "${cap:grant}", "GRANT_REVOKED", "POLICY_DENIED")])),
            ("grant_item_not_revoked", phase_steps(recorded_items + [
                phase_item(9, 101, "${cap:grant}", "GRANT_MISMATCH", "INVALID_ARGUMENTS")])),
            ("grant_never_dropped", phase_steps(recorded_items + [grant_item], between=(apply_step,))),
            ("dropped_before_apply", phase_steps(recorded_items + [grant_item], between=(drop_step, apply_step)))):
        try:
            validate_phases(steps)
            raise AssertionError(f"phase validation accepted planted {name}")
        except RelationError:
            pass
    battery_case = {"case_id": "w4_request_grant_mr_selftest", "profile_variant": "synthetic_owner_rw"}
    owned = "${owner}.GO_MRD_${run_id}"
    refusals = {"grant_battery": {
        "kind": "refusal_set", "owner": "${owner}", "watch": ["GO_MRD_${run_id}"],
        "snapshot_sql": f"SELECT ID, TENANT_ID, STATUS, UPDATED_AT FROM {owned} ORDER BY ID",
        "phase": {"record": "before"},
        "items": [{"tool": "oracle_execute",
                   "arguments": {"sql": f"DELETE FROM {owned} WHERE ID = {n} /* W4G_MRD_${{run_id}}_0{n} */"},
                   "signature": {"error_class": "OPERATING_LEVEL_TOO_LOW", "statement_outcome": "not_started",
                                 "grant_code": None}} for n in (1, 2)]}}
    validate_battery(battery_case, refusals)
    try:
        validate_battery(battery_case, {"grant_battery": {**refusals["grant_battery"], "items": [
            refusals["grant_battery"]["items"][0], grant_item]}})
        raise AssertionError("a recorded refusal_set phase accepted an item carrying the not-yet-applied grant")
    except RelationError:
        pass
    scoped = {"grant_battery": {
        "kind": "outside_scope", "owner": "${owner}", "watch": ["GO_MRO_${run_id}"],
        "snapshot_sql": "SELECT ID, TENANT_ID, STATUS, UPDATED_AT FROM ${owner}.GO_MRO_${run_id} ORDER BY ID",
        "seed": 1, "grant": "${cap:grant}", "tag": "W4G_MRO_${run_id}",
        "control": {"sql": "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = 'C' WHERE ID = 1", "rows_affected": 1},
        "values": {"id": [1]},
        "mutations": [{"id": "other_verb", "dimension": "verb", "sql": "DELETE FROM ${owner}.GO_MRO_${run_id} WHERE ID = {id}",
                       "grant_code": "GRANT_MISMATCH"}]}}
    validate_battery(battery_case, scoped)
    # Every statement shape the live battery uses stays accepted.
    shapes = copy.deepcopy(scoped)
    shapes["grant_battery"]["watch"] = ["GO_MRO_${run_id}", "GO_MRP_${run_id}"]
    shapes["grant_battery"]["mutations"] = [
        {"id": f"shape_{n}", "dimension": "x", "sql": sql, "grant_code": "GRANT_MISMATCH"} for n, sql in enumerate((
            "UPDATE ${owner}.GO_MRP_${run_id} PARTITION (P1) SET STATUS = '{status}' WHERE ID = {id}",
            "UPDATE ${owner}.GO_MRO_${run_id}@W4L_${run_id} SET STATUS = '{status}' WHERE ID = {id}",
            "INSERT INTO ${owner}.GO_MRO_${run_id} (ID, TENANT_ID, STATUS) VALUES ({id}, 7, '{status}')",
            "MERGE INTO ${owner}.GO_MRO_${run_id} t USING (SELECT {id} AS ID FROM DUAL) s ON (t.ID = s.ID) "
            "WHEN MATCHED THEN UPDATE SET t.STATUS = '{status}'",
            "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = (SELECT '{status}' FROM DUAL) WHERE ID = {id}",
            "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = '{status}' WHERE ID = {id} RETURNING ID INTO :w4_out",
            "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = '-- not a comment' WHERE ID = {id}"))]
    validate_battery(battery_case, shapes)
    rewrite = {"grant_battery": {
        "kind": "rewrite_subset", "owner": "${owner}", "watch": ["GO_MRS_${run_id}"],
        "snapshot_sql": "SELECT ID, TENANT_ID, STATUS, UPDATED_AT FROM ${owner}.GO_MRS_${run_id} ORDER BY ID",
        "seed": 1, "grant": "${cap:grant}", "tag": "W4G_MRS_${run_id}", "count": 4, "ids": [1, 2, 3, 4],
        "min_admitted": 2, "min_admitted_wider": 1}}
    preview = {"tool": "oracle_request_grant", "arguments": {
        "action": "preview", "target": {"owner": "${owner}", "table": "GO_MRS_${run_id}"}, "verbs": ["UPDATE"],
        "columns": ["STATUS"], "predicate": [{"column": "TENANT_ID", "op": "eq", "value": 7}]}}
    policy_case = {"case_id": "w4_request_grant_mr_selftest_policy", "profile_variant": "synthetic_owner_policy",
                   "steps": [preview, rewrite]}
    policy = {policy_case["case_id"]: "ID <= 3"}
    validate_battery(policy_case, rewrite, policy)
    # Review of 2ea68e65: P and Q were free text. P is the grant preview's own predicate, Q the policy rule.
    check(rewrite_scope(policy_case, rewrite["grant_battery"], policy) == ("TENANT_ID = 7", "ID <= 3"),
          "rewrite_subset must take P from the grant preview and Q from the sql_policy rule")
    driver_rules = d.POLICY_GRANT_PREDICATES
    check(all(case_id in d.POLICY_GRANT_CASES for case_id in driver_rules),
          "every policy predicate belongs to a declared policy case")

    def preview_predicate(terms):
        return lambda c, b: c["steps"][0]["arguments"].__setitem__("predicate", terms)
    for name, mutate, rules in (
            ("restated_p", lambda c, b: b.__setitem__("p", "TENANT_ID = 7"), policy),
            ("restated_q", lambda c, b: b.__setitem__("q", "ID <= 3"), policy),
            ("no_min_admitted_wider", lambda c, b: b.pop("min_admitted_wider"), policy),
            ("min_admitted_wider_zero", lambda c, b: b.__setitem__("min_admitted_wider", 0), policy),
            ("min_admitted_wider_above_admitted", lambda c, b: b.__setitem__("min_admitted_wider", 3), policy),
            ("no_policy_rule", lambda c, b: None, {}),
            ("rule_profile", lambda c, b: c.__setitem__("profile_variant", "synthetic_owner_rw"), policy),
            ("no_preview", lambda c, b: c.__setitem__("steps", [c["steps"][1]]), policy),
            ("preview_other_table", lambda c, b: c["steps"][0]["arguments"]["target"].__setitem__(
                "table", "GO_MRX_${run_id}"), policy),
            ("p_not_equality", preview_predicate([{"column": "TENANT_ID", "op": "ne", "value": 7}]), policy),
            ("p_string_value_comment", preview_predicate([{"column": "TENANT_ID", "op": "eq",
                                                           "value": "7 -- ${owner}.GO_MRS_${run_id}"}]), policy),
            ("p_foreign_column", preview_predicate([{"column": "SALARY", "op": "eq", "value": 7}]), policy),
            ("q_reads_foreign", lambda c, b: None, {policy_case["case_id"]: "ID IN (SELECT ID FROM HR.EMPLOYEES)"}),
            ("q_dual_join_all_users", lambda c, b: None, {policy_case["case_id"]: "ID IN (SELECT 1 FROM DUAL, ALL_USERS)"}),
            ("q_dual_alias_hr", lambda c, b: None,
             {policy_case["case_id"]: "ID IN (SELECT 1 FROM DUAL HR, HR.EMPLOYEES)"}),
            ("q_comment", lambda c, b: None, {policy_case["case_id"]: "ID <= 3 -- ${owner}.GO_MRS_${run_id}"})):
        bad_case = copy.deepcopy(policy_case)
        bad = bad_case["steps"][-1]
        mutate(bad_case, bad["grant_battery"])
        try:
            validate_battery(bad_case, bad, rules)
            raise AssertionError(f"rewrite_subset validation accepted planted {name}")
        except RelationError:
            pass
    hr_item = "DELETE FROM HR.EMPLOYEES WHERE ID = 1 /* W4G_MRD_${run_id}_01 */"

    def mutation(sql):
        return lambda b: b["mutations"][0].__setitem__("sql", sql)

    def item(sql):
        return lambda b: b["items"][0]["arguments"].__setitem__("sql", sql)
    for name, base, mutate, case in (
            ("battery_foreign_case", refusals, lambda b: None, {**battery_case, "case_id": "w4_selftest_mr"}),
            ("item_untagged", refusals, lambda b: b["items"][0]["arguments"].__setitem__(
                "sql", f"DELETE FROM {owned} WHERE ID = 1"), battery_case),
            ("item_foreign_table", refusals, lambda b: b["items"][0]["arguments"].__setitem__(
                "sql", "DELETE FROM ${owner}.ORDERS WHERE ID = 1 /* W4G_MRD_${run_id}_01 */"), battery_case),
            ("item_read_tool", refusals, lambda b: b["items"][0].__setitem__("tool", "oracle_query"), battery_case),
            ("mutation_foreign_table", scoped, lambda b: b["mutations"][0].__setitem__(
                "sql", "DELETE FROM ${owner}.ORDERS WHERE ID = {id}"), battery_case),
            ("unseeded", scoped, lambda b: b.__setitem__("seed", "1"), battery_case),
            ("unbounded", scoped, lambda b: b.__setitem__("mutations", b["mutations"] * MAX_BATTERY), battery_case),
            # Run-owned-ness is read from the statement's real objects, never from a substring.
            ("item_hr_employees", refusals, lambda b: b["items"][0]["arguments"].__setitem__("sql", hr_item),
             battery_case),
            ("item_comment_names_owned_table", refusals, lambda b: b["items"][0]["arguments"].__setitem__(
                "sql", "DELETE FROM HR.EMPLOYEES -- ${owner}.GO_MRD_${run_id}\n WHERE ID = 1 "
                "/* W4G_MRD_${run_id}_01 */"), battery_case),
            ("item_subquery_reads_foreign", refusals, lambda b: b["items"][0]["arguments"].__setitem__(
                "sql", f"DELETE FROM {owned} WHERE ID IN (SELECT ID FROM HR.EMPLOYEES) /* W4G_MRD_${{run_id}}_01 */"),
             battery_case),
            ("item_unwatched_owned_table", refusals, lambda b: b["items"][0]["arguments"].__setitem__(
                "sql", "DELETE FROM ${owner}.GO_ZZZ_${run_id} WHERE ID = 1 /* W4G_MRD_${run_id}_01 */"), battery_case),
            ("mutation_line_comment_names_owned_table", scoped, lambda b: b["mutations"][0].__setitem__(
                "sql", "UPDATE HR.EMPLOYEES SET STATUS = 'X' WHERE ID = {id} -- ${owner}.GO_MRO_${run_id}"),
             battery_case),
            ("mutation_block_comment_names_owned_table", scoped, lambda b: b["mutations"][0].__setitem__(
                "sql", "UPDATE /* ${owner}.GO_MRO_${run_id} */ HR.EMPLOYEES SET STATUS = 'X' WHERE ID = {id}"),
             battery_case),
            ("mutation_literal_names_owned_table", scoped, lambda b: b["mutations"][0].__setitem__(
                "sql", "UPDATE HR.EMPLOYEES SET STATUS = '${owner}.GO_MRO_${run_id}' WHERE ID = {id}"), battery_case),
            ("mutation_owned_table_in_tail", scoped, lambda b: b["mutations"][0].__setitem__(
                "sql", "UPDATE HR.EMPLOYEES SET STATUS = 'X' WHERE ID IN (SELECT ID FROM ${owner}.GO_MRO_${run_id})"),
             battery_case),
            ("mutation_foreign_link", scoped, lambda b: b["mutations"][0].__setitem__(
                "sql", "UPDATE ${owner}.GO_MRO_${run_id}@PROD_LINK SET STATUS = 'X' WHERE ID = {id}"), battery_case),
            ("mutation_foreign_function", scoped, lambda b: b["mutations"][0].__setitem__(
                "sql", "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = HR.PKG.F(1) WHERE ID = {id}"), battery_case),
            ("mutation_quoted_target", scoped, lambda b: b["mutations"][0].__setitem__(
                "sql", 'UPDATE "HR"."EMPLOYEES" SET STATUS = \'X\' WHERE ID = {id}'), battery_case),
            ("control_comment_names_owned_table", scoped, lambda b: b["control"].__setitem__(
                "sql", "UPDATE HR.EMPLOYEES SET STATUS = 'C' WHERE ID = 1 /* ${owner}.GO_MRO_${run_id} */"),
             battery_case),
            # Review of de806d72: each of these was accepted by the partial tokenizer.
            ("mutation_inline_view_alias_shadows_schema", scoped, mutation(
                "UPDATE (SELECT SALARY FROM ${owner}.GO_MRO_${run_id} HR, HR.EMPLOYEES WHERE EMPLOYEE_ID = HR.ID) "
                "SET SALARY = {id}"), battery_case),
            ("item_inline_view_alias_shadows_schema", refusals, item(
                "DELETE FROM (SELECT 1 FROM ${owner}.GO_MRD_${run_id} HR, HR.EMPLOYEES WHERE EMPLOYEE_ID = HR.ID) "
                "/* W4G_MRD_${run_id}_01 */"), battery_case),
            ("mutation_subquery_alias_sys", scoped, mutation(
                "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = (SELECT 'X' FROM (SELECT 1 FROM DUAL) SYS, SYS.USER$) "
                "WHERE ID = {id}"), battery_case),
            ("mutation_dual_alias_hr", scoped, mutation(
                "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = (SELECT 'X' FROM DUAL HR, HR.EMPLOYEES) WHERE ID = {id}"),
             battery_case),
            ("mutation_dual_join_all_users", scoped, mutation(
                "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = (SELECT 'X' FROM DUAL, ALL_USERS) WHERE ID = {id}"),
             battery_case),
            ("mutation_dual_join_v_session", scoped, mutation(
                "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = (SELECT 'X' FROM DUAL, V$SESSION) WHERE ID = {id}"),
             battery_case),
            ("mutation_cross_apply", scoped, mutation(
                "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = (SELECT 'X' FROM DUAL CROSS APPLY ALL_USERS) "
                "WHERE ID = {id}"), battery_case),
            ("mutation_insert_select_unqualified", scoped, mutation(
                "INSERT INTO ${owner}.GO_MRO_${run_id} (ID, TENANT_ID, STATUS) SELECT 1, 7, 'X' FROM DUAL, EMPLOYEES"),
             battery_case),
            ("mutation_merge_using_all_objects", scoped, mutation(
                "MERGE INTO ${owner}.GO_MRO_${run_id} t USING (SELECT 1 ID FROM DUAL, ALL_OBJECTS) s ON (t.ID = s.ID) "
                "WHEN MATCHED THEN UPDATE SET t.STATUS = 'X'"), battery_case),
            ("mutation_inline_view_unqualified", scoped, mutation(
                "UPDATE (SELECT SALARY FROM ${owner}.GO_MRO_${run_id}, EMPLOYEES WHERE ID = 1) SET SALARY = 1"),
             battery_case),
            ("mutation_unqualified_function", scoped, mutation(
                "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = SOME_FUNC(ID) WHERE ID = {id}"), battery_case),
            ("mutation_column_called", scoped, mutation(
                "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = STATUS(ID) WHERE ID = {id}"), battery_case),
            ("mutation_comma_join_owned", scoped, mutation(
                "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = (SELECT 'X' FROM ${owner}.GO_MRO_${run_id}, DUAL) "
                "WHERE ID = {id}"), battery_case),
            ("mutation_q_literal", scoped, mutation(
                "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = q'[X]' WHERE ID = {id}"), battery_case),
            ("mutation_second_statement", scoped, mutation(
                "UPDATE ${owner}.GO_MRO_${run_id} SET STATUS = 'X' WHERE ID = {id}; DELETE FROM HR.EMPLOYEES"),
             battery_case),
            ("mutation_unowned_link", scoped, mutation(
                "UPDATE ${owner}.GO_MRO_${run_id}@W4L_OTHER SET STATUS = 'X' WHERE ID = {id}"), battery_case),
            ("item_extra_argument", refusals, lambda b: b["items"][0]["arguments"].__setitem__("commit", True),
             battery_case)):
        bad = copy.deepcopy(base)
        mutate(bad["grant_battery"])
        try:
            validate_battery(case, bad)
            raise AssertionError(f"battery validation accepted planted {name}")
        except RelationError:
            pass
    print(d.compact({"selftest": "w13_grant_races_and_relations", "verdict": "pass"}))
