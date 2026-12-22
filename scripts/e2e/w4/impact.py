"""External W14 cases and comparisons against the independent Oracle observer."""

from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime
import json
from pathlib import Path
import re

from scrub import scrub


GOLDENS = {
    # Source W4 call, and the step index when the impact is on the preview step.
    "preview_sql_update": ("w4_impact_preview_dml_cost", None),
    "preview_sql_ddl": ("w4_execute_ddl_preview_token_apply", 0),
    "preview_dml": ("w4_preview_dml_row_estimate_matches_reread", None),
    "create_or_replace": ("w4_create_or_replace_procedure_preview_token_apply", 0),
    "patch_source": ("w4_impact_effects_golden", None),
    "compile_object": ("w4_compile_object_procedure_valid", 0),
    "set_session_level": ("w4_set_session_level_elevate_confirm", 0),
}
GOLDEN_PREFIX = "w4_impact_golden_"
DIRECTORY = Path(__file__).resolve().parents[3] / "tests/golden/impact"


def check(ok, message):
    if not ok:
        raise ValueError(message)


def conditional_ddl_on_lane(case, capabilities):
    fixture = case.get("conditional_ddl")
    if fixture is None:
        return True
    versions = [int(cap[8:]) for cap in capabilities if re.fullmatch(r"version:[0-9]+", cap)]
    check(len(versions) == 1, "conditional DDL needs one observed Oracle major version")
    return (versions[0] < 23) == (fixture["scenario"] == "pre23_refusal")


def conditional_object(connection, fixture):
    rows = connection.cursor().execute(
        "SELECT object_id, data_object_id, status, last_ddl_time FROM dba_objects "
        "WHERE owner=:1 AND object_name=:2 AND object_type=:3 AND subobject_name IS NULL",
        [fixture["owner"], fixture["name"], fixture["object_type"]]).fetchall()
    check(len(rows) <= 1, "conditional DDL dictionary target is ambiguous")
    return rows[0] if rows else None


def verify_conditional_identity(preview, fixture, existing):
    field = preview["impact"]["binding"]["decisive"]["objects"]
    check(field.get("status") == "computed" and len(field["value"]) == 1,
          "conditional DDL needs one computed target")
    fact, = field["value"]
    check(fact["identity"].get("status") == "computed", "conditional target identity unavailable")
    identity = json.loads(fact["identity"]["value"])
    owner, name, kind = (fixture[key] for key in ("owner", "name", "object_type"))
    if existing is None:
        check(identity == {"owner": owner, "name": name, "object_type": kind, "absent": True}
              and fact["status"] == {"status": "computed", "value": "ABSENT"}
              and identity["absent"] is True
              and fact["source_hash"] == {"status": "not_applicable", "reason": "no_source"},
              "wrong conditional absence identity")
    else:
        check(identity == [owner, name, kind, existing[0]]
              and fact["status"] == {"status": "computed", "value": existing[2]},
              "conditional present identity differs from the independent dictionary row")
    return identity


def verify_conditional_transition(phase, before, after):
    if phase == "create":
        check(before is None and after is not None and after[0] > 0 and after[2] == "VALID",
              "conditional CREATE did not create its target")
    elif phase == "drop":
        check(before is not None and after is None, "conditional DROP did not remove its target")
    else:
        check(before == after, "conditional no-op changed object ID, data object ID, status or LAST_DDL_TIME")


def conditional_ddl_apply(driver, client, case, row, connection):
    fixture, args = case["conditional_ddl"], case["call"]["arguments"]
    scenario = fixture["scenario"]
    phases = {"create_twice": ("create", "noop_present"), "create_index": ("create",),
              "drop_present": ("drop",), "drop_absent": ("noop_absent",)}[scenario]
    row["conditional_ddl"] = []
    for phase in phases:
        before = conditional_object(connection, fixture)
        check((before is not None) == (phase in {"drop", "noop_present"}), "wrong initial target state")
        preview = client.rpc("tools/call", {"name": "oracle_preview_sql", "arguments": args})
        driver.verify_envelope(preview)
        driver.verify_expect({"json_subset": {"execute_confirmation": {}}}, preview, None)
        structured = driver.tool_payload(preview)["structuredContent"]
        identity = verify_conditional_identity(structured, fixture, before)
        check(conditional_object(connection, fixture) == before, "conditional preview changed the dictionary")
        token = structured["execute_confirmation"]["confirm"]
        check(isinstance(token, str) and token, "conditional preview has no confirmation token")
        reply = client.rpc("tools/call", {"name": "oracle_execute", "arguments": {**args, "confirm": token}})
        driver.verify_envelope(reply)
        driver.verify_expect(case["expect"], reply, None)
        after = conditional_object(connection, fixture)
        verify_conditional_transition(phase, before, after)
        if scenario == "create_twice" and phase == "create":
            owner, name = fixture["owner"], fixture["name"]
            check(re.fullmatch(r"W4O_W4[0-9]{4}[A-F0-9]{6}", owner) and name == "T_COND_CREATE",
                  "conditional row marker requires its exact run-owned table")
            connection.cursor().execute(f'INSERT INTO "{owner}"."{name}" (ID) VALUES (:1)', [17])
            connection.commit()
            check(driver.db_rows(connection, f'SELECT ID FROM "{owner}"."{name}"') == [[17]],
                  "missing committed marker before second CREATE")
        row["conditional_ddl"].append({"phase": phase, "identity": identity,
                                       "before_id": before and before[0], "after_id": after and after[0]})
    return reply


def digest(value):
    check(isinstance(value, list) and len(value) == 32
          and all(type(byte) is int and 0 <= byte <= 255 for byte in value)
          and any(value), "invalid impact commitment")
    return bytes(value).hex()


def positive(value):
    return type(value) is int and value > 0


def canonical(bundle):
    """Keep the complete typed wire bundle. Validate run-specific evidence before scrubbing."""
    value = scrub(bundle)
    facts = value["binding"]["decisive"]
    for field in ("bind_hmac", "envelope_digest", "statement_digest", "compile_parse_closure_digest",
                  "effective_plan_digest"):
        if facts[field]["status"] == "computed":
            digest(facts[field]["value"])
            facts[field]["value"] = "<run_digest>"
    for name in ("rows", "dependents", "source_effects", "mutation_effect_closure",
                 "ddl_effect_closure", "predicted_invalid_set", "execution_identity"):
        field = facts["action_fields"].get(name, {})
        if field.get("status") == "computed":
            digest(field["value"])
            field["value"] = "<run_digest>"
    database = facts["db_identity"]
    if database["status"] == "computed":
        for key in ("dbid", "con_uid"):
            check(positive(database["value"][key]), f"invalid {key}")
            database["value"][key] = "<database_id>"
    for obj in facts["objects"].get("value", []):
        if obj["identity"]["status"] == "computed":
            identity = json.loads(obj["identity"]["value"])
            if isinstance(identity, list):
                check(len(identity) == 4 and positive(identity[3]), "invalid Oracle object identity")
                identity[3] = "<object_id>"
            obj["identity"]["value"] = identity
        for key in ("dependency_hash", "source_hash"):
            if obj[key]["status"] in {"estimated", "computed"}:
                digest(obj[key]["value"])
                obj[key]["value"] = "<run_digest>"
    dependencies = value["dependents"].get("value")
    if dependencies is not None:
        digest(dependencies["dependency_hash"])
        dependencies["dependency_hash"] = "<run_digest>"
        for node in dependencies["roots"] + dependencies["nodes"]:
            for key, marker in (("object_id", "<object_id>"), ("last_ddl_time", "<ddl_time>")):
                if node[key] is not None:
                    if key == "object_id":
                        check(positive(node[key]), "invalid catalog object ID")
                    else:
                        datetime.fromisoformat(node[key])
                    node[key] = marker
            if node["source_hash"].get("sha256") is not None:
                digest(node["source_hash"]["sha256"])
                node["source_hash"]["sha256"] = "<run_digest>"
        for edge in dependencies["edges"]:
            if edge["referenced_object_id"] is not None:
                check(positive(edge["referenced_object_id"]), "invalid referenced object ID")
                edge["referenced_object_id"] = "<object_id>"
    cost = value["cost"].get("value")
    if cost is not None:
        check(isinstance(cost["statement_id"], str)
              and re.fullmatch(r"OMCP_[0-9A-Z]{24}", cost["statement_id"]), "invalid plan statement ID")
        cost["statement_id"] = "<statement_id>"
    estimate = value["rows"].get("value")
    if isinstance(estimate, dict) and estimate.get("kind") == "snapshot_estimate":
        scn = estimate["scn"]
        if scn["kind"] == "window":
            check(positive(scn["scn_before"]) and positive(scn["scn_after"])
                  and scn["scn_before"] <= scn["scn_after"], "invalid row estimate SCN window")
            scn.update(scn_before="<scn>", scn_after="<scn>")
        else:
            check(scn["kind"] == "as_of" and positive(scn["observed_at_scn"]), "invalid as-of SCN")
            scn["observed_at_scn"] = "<scn>"
    return value


def goldens(cases):
    sources = {case["case_id"]: case for case in cases}
    for name, (source, index) in GOLDENS.items():
        case = deepcopy(sources[source])
        case["case_id"] = GOLDEN_PREFIX + name
        if index is not None:
            step = case.pop("steps")[index]
            case.update(tool=step["tool"], call={"arguments": step["arguments"]},
                        expect=step["expect"], db_reread=[], audit_expect=[])
        if name == "preview_dml":
            case["cleanup"] = [{"sql": "DROP TABLE ${owner}.T_PREVIEW_${run_id}"}]
        yield case


def compare_golden(name, bundle):
    actual = canonical(bundle)
    expected = json.loads((DIRECTORY / (name + ".json")).read_text())
    check(actual == expected, f"impact differs from {name}.json")


def capture(stdio, http, binary, source_sha, destination=DIRECTORY):
    """First recording only. Both release transports must independently agree."""
    import hashlib
    with Path(binary).open("rb") as stream:
        sha256 = hashlib.file_digest(stream, "sha256").hexdigest()
    captures = {}
    for transport, path in (("stdio", stdio), ("http", http)):
        result = json.loads(Path(path).read_text())
        check(result.get("verdict") == "pass" and not result.get("run_failure")
              and result["lane"] == "free23" and result["binary_sha256"] == sha256
              and result["binary_source_sha"] == source_sha
              and result["audit_verification"][transport]["verified"] is True,
              f"{transport}: wrong lane, binary provenance or audit verification")
        for name, (source, index) in GOLDENS.items():
            rows = [r for r in result["cases"] if r["case_id"] == source and r["transport"] == transport]
            check(len(rows) == 1 and rows[0]["lane"] == "free23" and rows[0]["verdict"] == "pass",
                  f"{transport}: missing unique passing {source}")
            call = rows[0] if index is None else rows[0]["steps"][index]
            bundle = canonical(call["actual"]["structuredContent"]["impact"])
            if transport == "stdio":
                captures[name] = bundle
            else:
                check(captures[name] == bundle, f"{source}: release transport bundles differ")
    paths = [destination / (name + ".json") for name in captures]
    check(not any(p.exists() for p in paths), "capture would replace an existing impact golden")
    destination.mkdir(parents=True, exist_ok=True)
    for path in paths:
        with path.open("x") as stream:
            json.dump(captures[path.stem], stream, indent=2, sort_keys=True)
            stream.write("\n")


def scenario(name, tool, level, arguments, expectation, **fields):
    case = {"case_id": "w4_impact_" + name, "tool": tool, "level": level,
            "transports": ["stdio", "http"], "requires": [], "setup": [],
            "call": {"arguments": arguments}, "expect": {"json_subset": expectation},
            "db_reread": [], "audit_expect": [], "on_unsupported": {"error_class": "RUNTIME_STATE_REQUIRED"}}
    return {**case, **fields}


OWNER = "${owner}"
STAMP = "${run_id}"
PARENT = f"{OWNER}.T_PARENT_{STAMP}"
ROWS_CASES = {"rows_estimate_equals_observed", "rows_read_only_estimate"}
DEPENDENTS = {"dependents_fixture_equality", "dependents_general_subset"}
# A marker on the candidate SET clause survives the candidate round trip but is
# absent from the COUNT predicate. COMMAND_TYPE distinguishes DML from an EXPLAIN.
TAG = "W14_CANDIDATE_"


def package_case(name):
    general = name == "dependents_general_subset"
    prefix = "GEN" if general else "EQL"
    def obj(letter):
        return f"{OWNER}.{prefix}_{letter}_{STAMP}"
    package = obj("K")
    setup = [f"CREATE PACKAGE {package} AS FUNCTION f RETURN NUMBER; FUNCTION g RETURN NUMBER; END;",
             f"CREATE VIEW {obj('V')} AS SELECT {package}.f() AS n FROM SYS.DUAL",
             f"CREATE PROCEDURE {obj('P')} AS n NUMBER; BEGIN n := {package}.g(); END;",
             f"CREATE FUNCTION {obj('F')} RETURN NUMBER AS BEGIN RETURN {package}.f(); END;"]
    if general:
        # Views can acquire direct dependencies on the original package as Oracle
        # expands their SQL. Each PL/SQL body names only its immediate predecessor.
        previous = f"{package}.f"
        for depth in range(1, 13):
            function = obj(f"L{depth}")
            setup.append(f"CREATE FUNCTION {function} RETURN NUMBER AS BEGIN RETURN {previous}(); END;")
            previous = function
    function = "f" if general else "replacement"
    sql = f"CREATE OR REPLACE PACKAGE {package} AS FUNCTION {function} RETURN NUMBER; END;"
    argument = {"source_code": sql}
    step = {"tool": "oracle_create_or_replace", "arguments": argument,
            "expect": {"json_subset": {"impact": {"dependents": {"status": "estimated"}}}},
            "capture": {"token": "/confirmation/confirm"}}
    case = scenario(name, step["tool"], "DDL", {**argument, "execute": True, "confirm": "${cap:token}"},
                    {"applied": True, "committed": True, "error_count": 0},
                    steps=[step], setup=[{"sql": statement} for statement in setup],
                    db_reread=[{"sql": f"SELECT STATUS FROM SYS.ALL_OBJECTS WHERE OWNER='{OWNER}' "
                                       f"AND OBJECT_NAME='{package.split('.')[-1]}' AND OBJECT_TYPE='PACKAGE'",
                                "rows": [["VALID"]]}],
                    audit_expect=[{"tool": step["tool"], "decision": "ALLOWED", "outcome": stage}
                                  for stage in ("PENDING", "SUCCEEDED")])
    case["call"]["mutation"] = True
    return case


def differential_cases(cases):
    yield from supplemental_cases()
    yield from token_cases()
    yield from shape_cases()
    sources = {case["case_id"]: case for case in cases}
    for name in sorted(DEPENDENTS):
        yield package_case(name)
    for name in sorted(ROWS_CASES):
        read_only = name == "rows_read_only_estimate"
        table = f"{OWNER}.W14_{'RO' if read_only else 'RW'}_{STAMP}"
        rows = [[1, "one"], [2, "two"], [7, "outside"]]
        sql = f"UPDATE /* {TAG}{STAMP}_{name.upper()} */ {table} SET LABEL='changed' WHERE ID IN (1,2)"
        case = scenario(name, "oracle_preview_sql", "READ_ONLY" if read_only else "READ_WRITE",
                       {"sql": sql}, {"impact": {"rows": {"status": "estimated",
                                                          "value": {"kind": "snapshot_estimate"}}}},
                       profile_variant="synthetic_owner" if read_only else "synthetic_owner_rw",
                       setup_phase="before_server" if read_only else "before_call",
                       requires=["priv:SELECT_V_SQL"],
                       setup=[{"sql": f"CREATE TABLE {table} (ID NUMBER PRIMARY KEY, LABEL VARCHAR2(40))"},
                              *[{"sql": f"INSERT INTO {table} VALUES ({i},'{label}')"} for i, label in rows]],
                       db_reread=[{"sql": f"SELECT ID, LABEL FROM {table} ORDER BY ID", "rows": rows}])
        if read_only:
            case["flashback_grant_owner"] = True
        yield case
    for name, source in (
            ("cost_interleaved_ids", "w4_explain_plan_interleaved_requests_own_statement_id"),
            ("cost_local_plan_table_trigger", "w4_explain_plan_local_plan_table_trigger_refused"),
            ("cost_private_synonym_shadow_refused", "w4_explain_plan_private_synonym_shadow_refused"),
            ("unavailable_no_privilege", "w4_explain_plan_privilege_limited_evidence_observed")):
        case = deepcopy(sources[source])
        case["case_id"] = "w4_impact_" + name
        if name == "cost_interleaved_ids":
            case["transports"] = ["stdio", "http"]
        if name in {"cost_local_plan_table_trigger", "cost_private_synonym_shadow_refused"}:
            tag = f"/* {TAG}{STAMP}_{name.upper()} */"
            for args in (case["call"]["arguments"], case["steps"][0]["arguments"]):
                verb, rest = args["sql"].split(" ", 1)
                args["sql"] = f"{verb} {tag} {rest}"
        if name == "unavailable_no_privilege":
            step = case.pop("steps")[0]
            args = step["arguments"].copy()
            args["sql"] = args["sql"].replace("SET ", f"SET /* {TAG}{STAMP}_LIMITED */ ")
            case.update(tool=step["tool"], call={"arguments": args}, expect=step["expect"])
        yield case


def dictionary_status(connection, owner):
    return {(o, name, kind): status for o, name, kind, status in connection.cursor().execute(
        "SELECT OWNER, OBJECT_NAME, OBJECT_TYPE, STATUS FROM SYS.ALL_OBJECTS "
        "WHERE OWNER = :owner AND SUBOBJECT_NAME IS NULL", {"owner": owner})}


def change_owner(case):
    args = case["call"]["arguments"]
    if not (args.get("execute") is True
            and case["tool"] in {"oracle_create_or_replace", "oracle_patch_source", "oracle_compile_object"}
            and any(step.get("tool") == case["tool"] for step in case.get("steps", []))):
        return None
    match = re.search(r"\bW4O_W4[0-9]{4}[A-F0-9]{6}\b", args.get("owner") or args.get("source_code", ""))
    return match.group() if match else None


def invalidations(prediction, before, after, required=None):
    """Compare new INVALID dictionary rows with the preview's bounded prediction."""
    def identity(obj):
        return (obj["owner"], obj["name"], obj["object_type"])
    roots = {identity(obj) for obj in prediction["requested_roots"]}
    predicted = {identity(obj) for obj in prediction["predicted_invalid_set"]}
    observed = {key for key, status in after.items()
                if status == "INVALID" and before.get(key) != "INVALID"} - roots
    missing, extra = sorted(observed - predicted), sorted(predicted - observed)
    check(not missing, f"invalidated dependents missing from impact: {missing}")
    if required is not None:
        check(all(before.get(key) == "VALID" for key in required), "fixture dependents were not initially VALID")
        check(not prediction["truncated"] and predicted == observed == required,
              f"fixture prediction {sorted(predicted)} differs from Oracle {sorted(observed)} or expected three")
    return {"observed_invalid": sorted(observed), "excess_prediction": extra,
            "truncated": prediction["truncated"], "truncation": prediction["truncation"]}


def candidate_ids(connection, marker):
    check(re.fullmatch(r"W14_CANDIDATE_W4[0-9]{4}[A-F0-9]{6}_[A-Z_]+", marker), "invalid case marker")
    return {r[0] for r in connection.cursor().execute(
        "SELECT DISTINCT SQL_ID FROM V$SQL WHERE REGEXP_LIKE(SQL_TEXT,'^[[:space:]]*(SELECT|UPDATE|DELETE|ALTER|CREATE)[[:space:]]','i') AND INSTR(SQL_TEXT,:tag)>0",
        {"tag": marker})}


def observe(case, connection):
    owner = change_owner(case)
    if owner:
        if case["case_id"] == "w4_impact_dependents_general_subset":
            stamp = owner.removeprefix("W4O_")
            chain = [f"GEN_K_{stamp}", *(f"GEN_L{i}_{stamp}" for i in range(1, 13))]
            edges = connection.cursor().execute(
                "SELECT NAME, REFERENCED_NAME FROM SYS.ALL_DEPENDENCIES "
                "WHERE OWNER=:owner AND REFERENCED_OWNER=:owner AND TYPE='FUNCTION'", {"owner": owner})
            observed = {(name, parent) for name, parent in edges if name in chain[1:] and parent in chain}
            check(observed == set(zip(chain[1:], chain)), "Oracle did not record the twelve-link dependency chain")
        return {"owner": owner, "before": dictionary_status(connection, owner)}
    name = case["case_id"].removeprefix("w4_impact_")
    if not monitored(name):
        return None
    sql = case["call"]["arguments"]["sql"]
    marker = re.search(r"W14_CANDIDATE_W4[0-9]{4}[A-F0-9]{6}_[A-Z_]+", sql).group()
    if name == "rows_autonomous_trigger_no_execution":
        owner = re.search(r"\bW4O_W4[0-9]{4}[A-F0-9]{6}\b", sql).group()
        stamp = owner.removeprefix("W4O_")
        state = connection.cursor().execute(
            "SELECT STATUS FROM SYS.ALL_TRIGGERS WHERE OWNER=:1 AND TRIGGER_NAME=:2",
            (owner, "W14_AU_" + stamp)).fetchall()
        check(state == [("ENABLED",)], "fixture UPDATE trigger is absent or disabled")
    check(not candidate_ids(connection, marker), "tagged candidate already present in V$SQL")
    if name == "rows_unsupported_shape_remote":
        link = re.search(r"@(W14_NONE_W4[0-9]{4}[A-F0-9]{6})", sql).group(1)
        links = connection.cursor().execute("SELECT DB_LINK FROM SYS.DBA_DB_LINKS "
                                            "WHERE DB_LINK=:1 OR DB_LINK LIKE :2", (link, link + ".%")).fetchall()
        check(not links, "remote-shape case requires its synthetic link to be absent")
    return {"marker": marker}


def release_clock(connection):
    """Undo a FIXED_DATE that a killed run left behind."""
    connection.cursor().execute("ALTER SYSTEM SET FIXED_DATE=NONE SCOPE=MEMORY")


@contextmanager
def same_ddl_second(case, connection):
    """Give both definitions of the coarse-time case one LAST_DDL_TIME.

    A preview can take longer than a second, so Oracle's SYSDATE, which stamps DDL,
    stands still from before the preview until after the second definition. This holds
    for the whole database, so run one W4 at a time on a lab.
    """
    if case["case_id"] != "w4_impact_token_source_change_coarse_ddl_time_refused":
        yield
        return
    cursor = connection.cursor()
    now, = cursor.execute("SELECT TO_CHAR(SYSDATE,'YYYY-MM-DD-HH24:MI:SS') FROM SYS.DUAL").fetchone()
    cursor.execute(f"ALTER SYSTEM SET FIXED_DATE='{now}' SCOPE=MEMORY")
    try:
        cursor.execute(case["setup"][0]["sql"].replace("CREATE VIEW ", "CREATE OR REPLACE VIEW ", 1))
        yield
    finally:
        release_clock(connection)


def compare_rows(rows, count):
    check(rows["status"] == "estimated" and rows["value"]["kind"] == "snapshot_estimate"
          and type(rows["value"]["value"]) is int and rows["value"]["value"] == count,
          f"snapshot estimate disagrees with independent COUNT(*)={count}")


def verify(case, row, connection, baseline, records):
    name = case["case_id"].removeprefix("w4_impact_")
    structured = row["actual"].get("structuredContent", {})
    if case["case_id"].startswith(GOLDEN_PREFIX):
        compare_golden(case["case_id"][len(GOLDEN_PREFIX):], structured["impact"])
    if not baseline:
        return
    if "owner" in baseline:
        if not (structured.get("applied") or structured.get("compiled")):
            return
        previews = [s["actual"]["structuredContent"] for s in row["steps"] if s.get("tool") == case["tool"]]
        field = previews[-1]["impact"]["dependents"]
        check(field["status"] == "estimated", "successful fixture change has no bounded dependent prediction")
        owner = baseline["owner"]
        required = None
        if name == "dependents_fixture_equality":
            stamp = owner.removeprefix("W4O_")
            required = {(owner, f"EQL_{letter}_{stamp}", kind)
                        for letter, kind in (("V", "VIEW"), ("P", "PROCEDURE"), ("F", "FUNCTION"))}
        # W4 keeps run IDs scrubbed in the JSONL step history. Restore this
        # run's stamp only in the object names used against the live dictionary.
        prediction = deepcopy(field["value"])
        for obj in prediction["requested_roots"] + prediction["predicted_invalid_set"]:
            for key in ("owner", "name"):
                obj[key] = obj[key].replace("<run_id>", owner.removeprefix("W4O_"))
        observation = invalidations(prediction, baseline["before"], dictionary_status(connection, owner), required)
        row["invalidation_comparison"] = scrub(observation)
        if name == "dependents_general_subset":
            procedure = (owner, "GEN_P_" + owner.removeprefix("W4O_"), "PROCEDURE")
            check(baseline["before"].get(procedure) == "VALID" and procedure in observation["observed_invalid"],
                  "removing package function g did not invalidate its procedure in Oracle")
            check(prediction["truncated"] and "depth" in prediction["truncation"],
                  "deep fixture did not exercise the dependency depth limit")
            deepest = "GEN_L12_" + owner.removeprefix("W4O_")
            check(all(obj["name"] != deepest for obj in prediction["predicted_invalid_set"]),
                  "prediction included the function beyond the depth limit")
        return
    check(not candidate_ids(connection, baseline["marker"]), "tagged candidate found in V$SQL")
    check(not any(r["tool"] in {"oracle_execute", "oracle_preview_dml", "oracle_compile_object", "oracle_create_or_replace"}
                  and r["decision"] == "ALLOWED"
                  for r in records), "candidate execution found in preview audit")
    row["candidate_sql_ids"] = []
    row["candidate_executions"] = 0
    if name in ROWS_CASES:
        # Derive the relation from the independently declared fixture re-read.
        table = case["db_reread"][0]["sql"].split(" FROM ")[1].split(" ORDER BY ")[0]
        count, = connection.cursor().execute(f"SELECT COUNT(*) FROM {table} WHERE ID IN (1,2)").fetchone()
        check([r["outcome"] for r in records if r["tool"] == "impact_probe"] == ["PENDING", "SUCCEEDED"],
              "expected one separately audited impact COUNT")
        compare_rows(structured["impact"]["rows"], count)
        row["independent_row_count"] = count


def monitored(name):
    return (name in ROWS_CASES | {"cost_local_plan_table_trigger", "cost_private_synonym_shadow_refused",
                                  "unavailable_no_privilege", "rows_autonomous_trigger_no_execution",
                                  "decisive_timeout_ddl_refused", "token_changed_bind_refused",
                                  "token_dependent_altered_refused", "token_source_change_coarse_ddl_time_refused"}
            or name.startswith("rows_unsupported_shape_"))


def token_cases():
    candidate = {"sql": f"UPDATE /* {TAG}{STAMP}_BIND */ {PARENT} SET LABEL=:1 WHERE ID=:2",
                 "binds": ["w14-original", 1], "commit": True}
    for name in ("token_changed_bind_refused", "token_scn_advance_accepted", "bind_redaction_canary",
                 "token_dependent_altered_refused", "token_source_change_coarse_ddl_time_refused"):
        ddl = name in {"token_dependent_altered_refused", "token_source_change_coarse_ddl_time_refused"}
        preview = deepcopy(candidate)
        target = f"{OWNER}.{'W14_DEP' if name == 'token_dependent_altered_refused' else 'W14_COARSE'}_{STAMP}"
        setup = []
        if ddl:
            setup.append({"sql": f"CREATE VIEW {target} AS SELECT ID FROM {PARENT}"})
            if name == "token_dependent_altered_refused":
                setup.append({"sql": f"CREATE VIEW {OWNER}.W14_LEAF_{STAMP} AS SELECT ID FROM {target}"})
            preview = {"sql": f"ALTER /* {TAG}{STAMP}_{name.upper()} */ VIEW {target} COMPILE", "commit": True}
        else:
            preview["sql"] = preview["sql"].replace("_BIND */", f"_{name.upper()} */")
            preview["binds"][0] = f"W14_{STAMP}_bind" if name == "bind_redaction_canary" else "w14-original"
        if name == "token_scn_advance_accepted":
            setup.append({"sql": f"CREATE TABLE {OWNER}.W14_SCN_{STAMP} (N NUMBER)"})
        args = {**preview, "confirm": "${cap:token}"}
        step = {"tool": "oracle_preview_sql", "arguments": preview,
                "expect": {"json_subset": {"gate_decision": "allow", "execute_confirmation": {}}},
                "capture": {"token": "/execute_confirmation/confirm"}}
        refused = name.endswith("_refused")
        if name == "token_changed_bind_refused":
            args["binds"] = ["w14-changed", 1]
        if ddl:
            reread = [{"sql": f"SELECT STATUS FROM SYS.ALL_OBJECTS WHERE OWNER='{OWNER}' "
                              f"AND OBJECT_NAME='{target.split('.')[-1]}' AND OBJECT_TYPE='VIEW'",
                       "rows": [["VALID"]]}]
        else:
            role = {"token_scn_advance_accepted": "SC", "bind_redaction_canary": "RC",
                    "token_changed_bind_refused": "BC"}[name]
            table = f"{OWNER}.W14_{role}_{STAMP}"
            setup.extend([{"sql": f"CREATE TABLE {table} (ID NUMBER PRIMARY KEY, LABEL VARCHAR2(40))"},
                          {"sql": f"INSERT INTO {table} VALUES (1,'before')"}])
            preview["sql"] = args["sql"] = preview["sql"].replace(PARENT, table)
            reread = [{"sql": f"SELECT LABEL FROM {table} WHERE ID=1",
                       "rows": [["before" if refused else preview["binds"][0]]]}]
        expect = {"error_class": "REPREVIEW_REQUIRED"} if refused else {
            "executed": True, "committed": True, "rows_affected": 1}
        case = scenario(name, "oracle_execute", "DDL" if ddl else "READ_WRITE", args, expect,
                        setup=setup, steps=[step], db_reread=reread)
        if not ddl:
            case["profile_variant"] = "synthetic_owner_rw"
        if not refused:
            case["flashback_grant_owner"] = True
            case["call"]["mutation"] = True
            case["audit_expect"] = [
                *[{"tool": "impact_probe", "decision": "ALLOWED", "outcome": stage}
                  for stage in ("PENDING", "SUCCEEDED", "PENDING", "SUCCEEDED")],
                *[{"tool": "oracle_execute", "decision": "ALLOWED", "outcome": stage}
                  for stage in ("PENDING", "SUCCEEDED")],
            ]
        yield case


def shape_cases():
    view = f"{OWNER}.W14_IO_{STAMP}"
    partitioned = f"{OWNER}.W14_PART_{STAMP}"
    collection = f"{OWNER}.W14_NEST_{STAMP}"
    # A missing run-owned link is verified through the dictionary before the call.
    # None of these fixtures needs an external database or a user-supplied routine.
    shapes = {
        "instead_of_view": (view, [
            f"CREATE VIEW {view} AS SELECT ID, LABEL FROM {PARENT}",
            f"CREATE TRIGGER {OWNER}.W14_IO_TR_{STAMP} INSTEAD OF UPDATE ON {view} BEGIN NULL; END;"]),
        "inline_view": (f"(SELECT ID, LABEL FROM {PARENT})", []),
        "partition_extended": (f"{partitioned} PARTITION (P1)", [
            f"CREATE TABLE {partitioned} (ID NUMBER, LABEL VARCHAR2(40)) PARTITION BY RANGE(ID) "
            " (PARTITION P1 VALUES LESS THAN (10))"]),
        "remote": (f"{PARENT}@W14_NONE_{STAMP}", []),
        "current_of": (PARENT, [
            f"CREATE PROCEDURE {OWNER}.W14_CURSOR_P_{STAMP} AS "
            f"CURSOR W14_CURSOR IS SELECT ID FROM {PARENT} FOR UPDATE; "
            f"BEGIN FOR r IN W14_CURSOR LOOP UPDATE {PARENT} SET LABEL='shape' WHERE CURRENT OF W14_CURSOR; "
            "END LOOP; END;"]),
        "table_collection": (f"TABLE(SELECT ITEMS FROM {collection} WHERE ID=1)", [
            f"CREATE TYPE {OWNER}.W14_NUMS_{STAMP} AS TABLE OF NUMBER",
            f"CREATE TABLE {collection} (ID NUMBER, ITEMS {OWNER}.W14_NUMS_{STAMP}) "
            f"NESTED TABLE ITEMS STORE AS W14_ITEMS_{STAMP}"]),
    }
    for shape, (target, setup) in shapes.items():
        name = "rows_unsupported_shape_" + shape
        tag = f"/* {TAG}{STAMP}_{shape.upper()} */"
        if shape == "table_collection":
            sql = f"DELETE {tag} FROM {target} WHERE COLUMN_VALUE=1"
        else:
            predicate = "CURRENT OF W14_CURSOR" if shape == "current_of" else "ID=1"
            sql = f"UPDATE {tag} {target} SET LABEL='shape' WHERE {predicate}"
        yield scenario(name, "oracle_preview_sql", "READ_ONLY", {"sql": sql},
                       {"impact": {"rows": {"status": "unavailable", "reason": "unsupported_dml_shape"}}},
                       profile_variant="synthetic_owner", setup_phase="before_server",
                       requires=["priv:SELECT_V_SQL"], setup=[{"sql": stmt} for stmt in setup],
                       db_reread=[{"sql": f"SELECT LABEL FROM {PARENT} WHERE ID=1", "rows": [["parent-1"]]}])


def between_preview_and_apply(driver, connection, case, row):
    name = case["case_id"].removeprefix("w4_impact_")
    if name not in {"token_scn_advance_accepted", "token_dependent_altered_refused",
                    "token_source_change_coarse_ddl_time_refused"}:
        return
    sql = case["call"]["arguments"]["sql"]
    owner = re.search(r"\bW4O_W4[0-9]{4}[A-F0-9]{6}\b", sql).group()
    stamp = owner.removeprefix("W4O_")
    if name == "token_scn_advance_accepted":
        def scn():
            return connection.cursor().execute("SELECT CURRENT_SCN FROM V$DATABASE").fetchone()[0]
        before = scn()
        driver.apply_setup(connection, [{"sql": f"INSERT INTO {owner}.W14_SCN_{stamp} (N) VALUES (1)"}])
        after = scn()
        check(positive(before) and after > before, "Oracle SCN did not advance")
        row["observer_scn_advanced"] = True
    else:
        coarse = name == "token_source_change_coarse_ddl_time_refused"
        view = ("W14_COARSE_" if coarse else "W14_LEAF_") + stamp
        source = ("T_PARENT_" if coarse else "W14_DEP_") + stamp
        def read_view():
            return connection.cursor().execute(
                "SELECT o.OBJECT_ID, o.LAST_DDL_TIME, v.TEXT FROM SYS.ALL_OBJECTS o "
                "JOIN SYS.ALL_VIEWS v ON v.OWNER=o.OWNER AND v.VIEW_NAME=o.OBJECT_NAME "
                "WHERE o.OWNER=:1 AND o.OBJECT_NAME=:2 AND o.OBJECT_TYPE='VIEW'",
                (owner, view)).fetchone()
        old_id, old_time, old_text = read_view()
        driver.apply_setup(connection, [{"sql": f"CREATE OR REPLACE VIEW {owner}.{view} AS "
                                               f"SELECT ID FROM {owner}.{source} WHERE ID>0"}])
        new_id, new_time, new_text = read_view()
        check(old_id == new_id and old_text != new_text, "independent dictionary source did not change")
        if coarse:
            check(old_time == new_time, "coarse timestamp precondition missed in Oracle")
            preview = row["steps"][-1]["actual"]["structuredContent"]["impact"]["dependents"]["value"]
            check([root["last_ddl_time"] for root in preview["roots"]] == [old_time.isoformat()],
                  "the confirmed preview did not read the recreated view")
        row["observer_source_changed"] = True
        row["observer_same_ddl_second"] = old_time == new_time


def supplemental_cases():
    # The existing run-owned fixture exposes AUTO_PROC, an autonomous audit
    # marker. No callback is installed on a server-owned object.
    table = f"{OWNER}.W14_TR_{STAMP}"
    yield scenario("rows_autonomous_trigger_no_execution", "oracle_preview_dml", "READ_WRITE",
                   {"sql": f"UPDATE /* {TAG}{STAMP}_AUTO */ {table} SET ID=2 WHERE ID=1"},
                   {"sandbox": {"status": "not_applicable", "reason": "untrusted_triggers"}},
                   profile_variant="synthetic_owner_rw",
                   setup=[{"sql": f"CREATE TABLE {table} (ID NUMBER)"},
                          {"sql": f"INSERT INTO {table} VALUES (1)"},
                          {"sql": f"CREATE TRIGGER {OWNER}.W14_AU_{STAMP} AFTER UPDATE ON {table} "
                                  f"BEGIN {OWNER}.PKG_W4_{STAMP}.AUTO_PROC(1411); END;"}],
                   cleanup=[{"sql": f"DROP TRIGGER {OWNER}.W14_AU_{STAMP}"}],
                   cleanup_reread=[{"sql": f"SELECT COUNT(*) FROM SYS.ALL_TRIGGERS WHERE OWNER='{OWNER}' "
                                           f"AND TRIGGER_NAME='W14_AU_{STAMP}'", "rows": [[0]]}],
                   db_reread=[{"sql": f"SELECT ID FROM {table}", "rows": [[1]]},
                              {"sql": f"SELECT COUNT(*) FROM {OWNER}.T_AUTO_{STAMP} WHERE ID=1411",
                               "rows": [[0]]}])
    args = {"sql": f"UPDATE /* {TAG}{STAMP}_KEY */ {PARENT} SET LABEL='w14' WHERE ID=:1", "binds": [1]}
    yield scenario("bind_dictionary_attack_fails", "oracle_preview_sql", "READ_WRITE", args,
                   {"impact": {"binding": {"decisive": {"bind_hmac": {"status": "computed"}}}}},
                   profile_variant="synthetic_owner_rw")
    # Keep the dependency-only deadline distinct from a generic request timeout.
    root = f"{OWNER}.W14_TO_{STAMP}"
    setup = [f"CREATE VIEW {root} AS SELECT ID FROM {PARENT}"]
    for i in range(20):
        setup.append(f"CREATE VIEW {OWNER}.W14_TO{i}_{STAMP} AS SELECT ID FROM {root}")
    sql = f"ALTER /* {TAG}{STAMP}_TIMEOUT */ VIEW {root} COMPILE"
    yield scenario("decisive_timeout_ddl_refused", "oracle_preview_sql", "DDL",
                   {"sql": sql, "timeout_seconds": 30},
                   {"error_class": "IMPACT_DECISIVE_UNAVAILABLE", "statement_outcome": "not_started",
                    "impact_decisive": {"field": "dependents", "reason": "timeout"}},
                   setup=[{"sql": statement} for statement in setup],
                   db_reread=[{"sql": f"SELECT STATUS FROM SYS.ALL_OBJECTS WHERE OWNER='{OWNER}' "
                                      f"AND OBJECT_NAME='W14_TO_{STAMP}' AND OBJECT_TYPE='VIEW'", "rows": [["VALID"]]}])


def verify_redaction(driver, case, records, binary, env, audit_path):
    import subprocess
    canary = case["call"]["arguments"]["binds"][0]
    writes = [r for r in records if r["tool"] == "oracle_execute" and r["decision"] == "ALLOWED"]
    check([r["outcome"] for r in writes] == ["PENDING", "SUCCEEDED"], "missing committed bind audit pair")
    check(any(re.fullmatch(r"sha256:[0-9a-f]{64}", r.get("decisive_digest") or "") for r in writes),
          "bound execution missing its decisive audit digest")
    check(canary not in audit_path.read_text(), "bind canary present in audit JSONL")
    report = subprocess.run([str(binary), "--json", "audit", "report", str(audit_path)],
                            env=env, text=True, capture_output=True, check=True, timeout=60)
    document = json.loads(report.stdout)
    check(document["verification"] == "verified", "session report failed audit verification")
    driver.verify_report_timeline(document["report"], driver.audit_records(audit_path))
    check(canary not in report.stdout, "bind canary present in session report")


def verify_independent_bind_key(driver, case, row, client, binary, env, lane):
    # A known low-entropy test input and the same SQL go to two fresh-key
    # processes. A public input-only digest would agree across both.
    def commitment(payload):
        check(payload.get("isError") is False, "bind commitment control was refused")
        return digest(payload["structuredContent"]["impact"]["binding"]["decisive"]["bind_hmac"]["value"])
    arguments = case["call"]["arguments"]
    call = {"name": case["tool"], "arguments": arguments}
    original = commitment(row["actual"])
    repeated = commitment(driver.tool_payload(client.rpc("tools/call", call)))
    changed = commitment(driver.tool_payload(client.rpc("tools/call", {
        **call, "arguments": {**arguments, "binds": [2]}})))
    check(original == repeated and original != changed, "bind commitment ignored or randomized the input")
    state = Path(env["XDG_STATE_HOME"]) / "w14-key-control"
    other_env = {**env, "XDG_STATE_HOME": str(state)}
    other = driver.StdioClient(binary, lane + "_owner_rw", other_env)
    try:
        driver.initialize(other)
        driver.elevate(other, "READ_WRITE")
        independent = commitment(driver.tool_payload(other.rpc("tools/call", call)))
        check(independent != original, "independent process reproduced the bind commitment")
    finally:
        other.close()
    check(driver.audit_verify(binary, state / "oraclemcp/audit/audit.jsonl", other_env),
          "independent bind-control audit did not verify")
    row["bind_key_controls"] = {"same_key_same_value": True, "changed_value_differs": True,
                                "independent_key_differs": True}


class PlanBarrier:
    """Rendezvous via two run-specific Oracle pipes before submitting the plan RPCs."""

    def __init__(self, driver, lane):
        import secrets
        import threading
        self.driver = driver
        self.lane = lane
        self.settings = driver.load_lane(driver.HERE / "rig.toml", lane)
        self.prefix = "W14PLAN_" + secrets.token_hex(12)
        self.lock = threading.Lock()
        self.entered = 0

    def wait(self, name, parties):
        check(parties == 2, "plan rendezvous needs two clients")
        with self.lock:
            index = self.entered
            self.entered += 1
        check(index in (0, 1), "unexpected third plan client")
        connection, _ = self.driver.connect_admin(self.lane, self.settings)
        try:
            cursor = connection.cursor()
            status = cursor.var(int)
            peer = cursor.var(int)
            cursor.execute(
                "BEGIN SYS.DBMS_PIPE.PACK_MESSAGE(TO_NUMBER(:idx)); "
                ":s := SYS.DBMS_PIPE.SEND_MESSAGE(:destination, 10); END;",
                {"idx": index, "s": status, "destination": self.prefix + str(1 - index)})
            check(status.getvalue() == 0, "Oracle plan barrier send failed")
            cursor.execute(
                "BEGIN :s := SYS.DBMS_PIPE.RECEIVE_MESSAGE(:source, 10); "
                "IF :s = 0 THEN SYS.DBMS_PIPE.UNPACK_MESSAGE(:peer); END IF; END;",
                {"s": status, "source": self.prefix + str(index), "peer": peer})
            check(status.getvalue() == 0 and peer.getvalue() == 1-index,
                  "missing independent peer at the Oracle plan barrier")
        finally:
            connection.close()


def interleaved_plans(driver, client, case, transport, lane, binary, env):
    barrier = PlanBarrier(driver, lane)
    if transport == "http":
        return check_plans(driver, case, driver.parallel_http_call(client, case, barrier))
    other_env = {**env, "XDG_STATE_HOME": str(Path(env["XDG_STATE_HOME"]) / "w14-plan-peer")}
    peer = driver.StdioClient(binary, lane, other_env)
    try:
        driver.initialize(peer)
        driver.elevate(peer, "READ_WRITE")
        reply = driver.parallel_http_call(client, case, barrier, [client.rpc, peer.rpc])
    finally:
        peer.close()
    check(driver.audit_verify(binary, Path(other_env["XDG_STATE_HOME"]) / "oraclemcp/audit/audit.jsonl", other_env),
          "independent plan client's audit failed verification")
    return check_plans(driver, case, reply)


def check_plans(driver, case, reply):
    results = driver.tool_payload(reply)["structuredContent"]["parallel"]
    names = [worker["plan_contains"] for worker in case["call"]["parallel"]]
    check(len(results) == len(names) == 2 and names[0] != names[1], "two distinguishable plans required")
    for index, result in enumerate(results):
        plan = result["plan"]
        check(names[index] in json.dumps(plan) and names[1-index] not in json.dumps(plan),
              "interleaved request included the peer's plan")
        for record in plan:
            if isinstance(record, dict) and "statement_id" in record:
                check(record["statement_id"] == result["diagnostic_write"]["statement_id"],
                      "plan record carries a different statement ID")
    return reply


def selftest():
    # Structural verifier tests. Live cases supply their own observations.
    def rejects(function, *args):
        try:
            function(*args)
        except ValueError:
            return
        raise AssertionError(f"{function.__name__} accepted a contradictory observation")
    fixture = {"owner": "Fixture", "name": "Café.Index", "object_type": "INDEX"}
    existing = (41, 43, "VALID", "2026-01-01")
    fact = {"identity": {"status": "computed", "value": json.dumps(["Fixture", "Café.Index", "INDEX", 41])},
            "status": {"status": "computed", "value": "VALID"}}
    preview = {"impact": {"binding": {"decisive": {"objects": {"status": "computed", "value": [fact]}}}}}
    verify_conditional_identity(preview, fixture, existing)
    rejects(verify_conditional_identity, preview, {**fixture, "name": "Cafe.Index"}, existing)
    rejects(verify_conditional_identity, preview, fixture, (45, *existing[1:]))
    rejects(verify_conditional_identity, preview, fixture, None)
    fact.update(identity={"status": "computed", "value": json.dumps({**fixture, "absent": True})},
                status={"status": "computed", "value": "ABSENT"},
                source_hash={"status": "not_applicable", "reason": "no_source"})
    verify_conditional_identity(preview, fixture, None)
    rejects(verify_conditional_identity, preview, fixture, existing)
    fact["source_hash"] = {"status": "unknown", "reason": "catalog_unavailable"}
    rejects(verify_conditional_identity, preview, fixture, None)
    verify_conditional_transition("noop_present", existing, existing)
    rejects(verify_conditional_transition, "noop_present", existing, (41, 43, "VALID", "2026-01-02"))
    rejects(verify_conditional_transition, "noop_absent", None, existing)
    rejects(verify_conditional_transition, "drop", existing, existing)
    for version in (18, 21, 23, 26):
        for scenario in ("pre23_refusal", "create_twice", "create_index", "drop_present", "drop_absent"):
            applies = conditional_ddl_on_lane({"conditional_ddl": {"scenario": scenario}}, {f"version:{version}"})
            check(applies == ((version < 23) == (scenario == "pre23_refusal")), "conditional DDL scheduled on wrong lane")
    field = {"status": "estimated", "value": {"kind": "snapshot_estimate", "value": 2}}
    compare_rows(field, 2)
    rejects(compare_rows, field, 3)
    obj = {"owner": "FIXTURE", "name": "DEPENDENT", "object_type": "VIEW"}
    key = ("FIXTURE", "DEPENDENT", "VIEW")
    prediction = {"requested_roots": [], "predicted_invalid_set": [obj], "truncated": False, "truncation": []}
    before, after = {key: "VALID"}, {key: "INVALID"}
    invalidations(prediction, before, after, {key})
    missing = {**prediction, "predicted_invalid_set": [], "truncated": True, "truncation": ["depth"]}
    rejects(invalidations, missing, before, after)
    check(invalidations(prediction, before, before)["excess_prediction"] == [key], "lost excess prediction")
    rejects(invalidations, prediction, before, before, {key})
    for name in GOLDENS:
        bundle = json.loads((DIRECTORY / (name + ".json")).read_text())
        check(set(bundle) >= {"binding", "cost", "dependents", "effects", "locks", "reversibility", "rows", "sast"},
              f"{name}: incomplete recorded impact golden")


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Record the first W14 goldens from two live runs")
    for option in ("stdio", "http", "release-binary", "source-sha"):
        parser.add_argument("--" + option, required=True)
    args = parser.parse_args()
    capture(args.stdio, args.http, args.release_binary, args.source_sha)
