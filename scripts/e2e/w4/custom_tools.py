"""Run-owned signed package invocation through a separate W4 service."""

import json
import re
import secrets
import subprocess
import threading
import time


# Each run has its own schema, so these names are stable on both transports.
UNSIGNED = "w4_pkg_unsigned"
MEMBERS = {
    "w4_pkg_pure": ("PURE_FN", "FUNCTION PURE_FN(P_ID NUMBER) RETURN NUMBER",
                    "BEGIN RETURN P_ID + 1; END;"),
    "w4_pkg_insert": ("DML_PROC", "PROCEDURE DML_PROC(P_ID NUMBER)",
                      "BEGIN INSERT INTO {owner}.W4_PKG_ROWS(ID) VALUES(P_ID); END;"),
    UNSIGNED: ("UNSIGNED_PROC", "PROCEDURE UNSIGNED_PROC(P_ID NUMBER)",
               "BEGIN INSERT INTO {owner}.W4_PKG_ROWS(ID) VALUES(P_ID); END;"),
    "w4_pkg_create": ("DDL_PROC", "PROCEDURE DDL_PROC",
                      "BEGIN EXECUTE IMMEDIATE 'CREATE TABLE {owner}.W4_PKG_CREATED (ID NUMBER)'; END;"),
    "w4_pkg_mixed": ("MIXED_PROC", "PROCEDURE MIXED_PROC",
                     "BEGIN INSERT INTO {owner}.W4_PKG_ROWS(ID) VALUES(3); "
                     "EXECUTE IMMEDIATE 'CREATE TABLE {owner}.W4_PKG_MIXED (ID NUMBER)'; END;"),
    "w4_pkg_commit": ("COMMIT_PROC", "PROCEDURE COMMIT_PROC", "BEGIN COMMIT; END;"),
    "w4_pkg_auto": ("AUTO_PROC", "PROCEDURE AUTO_PROC", "PRAGMA AUTONOMOUS_TRANSACTION; BEGIN NULL; END;"),
    "w4_pkg_dynamic": ("VARIABLE_PROC", "PROCEDURE VARIABLE_PROC",
                       "sql_text VARCHAR2(100) := 'CREATE TABLE {owner}.W4_PKG_VARIABLE (ID NUMBER)'; "
                       "BEGIN EXECUTE IMMEDIATE sql_text; END;"),
    "w4_pkg_clock": ("CLOCK_PROC", "PROCEDURE CLOCK_PROC",
                     "ticks NUMBER; BEGIN ticks := SYS.DBMS_UTILITY.GET_TIME; END;"),
    "w4_pkg_scalar": ("SCALAR_FN", "FUNCTION SCALAR_FN RETURN NUMBER", "BEGIN RETURN 17; END;"),
    "w4_pkg_out": ("OUT_PROC", "PROCEDURE OUT_PROC(P_VALUE OUT NUMBER)", "BEGIN P_VALUE := 17; END;"),
    "w4_pkg_inout": ("IO_PROC", "PROCEDURE IO_PROC(P_VALUE IN OUT NUMBER)",
                     "BEGIN P_VALUE := P_VALUE + 1; END;"),
    "w4_pkg_cursor": ("CURSOR_PROC", "PROCEDURE CURSOR_PROC(P_VALUE OUT SYS_REFCURSOR)",
                      "BEGIN OPEN P_VALUE FOR SELECT 17 FROM DUAL; END;"),
    "w4_pkg_output": ("PRINT_PROC", "PROCEDURE PRINT_PROC",
                      "BEGIN SYS.DBMS_OUTPUT.PUT_LINE('W4 public fixture'); END;"),
}
MASKED = {"w4_pkg_scalar", "w4_pkg_out", "w4_pkg_inout", "w4_pkg_cursor", "w4_pkg_output"}


def is_case(case):
    return case["tool"] in MEMBERS


def doctor_findings(binary, env, profile):
    result = subprocess.run([str(binary), "--json", "doctor", "--online", "--profile", profile],
                            env=env, text=True, capture_output=True, timeout=90)
    report = json.loads(result.stdout)
    check, = [item for item in report["checks"] if item["id"] == 9]
    return check.get("custom_tool_findings", [])


def write_definition(directory, tool, owner, member, subprogram_id, pin):
    lines = ["[[tool]]", f'name = "{tool}"', 'description = "W4 synthetic package invocation"',
             f'closure_sha256 = "{pin}"',
             f'routine = {{ owner = "{owner}", package = "W4_PACKAGE_{member}", member = "{member}", '
             f'subprogram_id = {subprogram_id} }}']
    if member in {"PURE_FN", "DML_PROC", "UNSIGNED_PROC"}:
        slots = ['{oracle_name="P_ID", oracle_type="NUMBER", direction="IN", bind_name="id"}']
        if member == "PURE_FN":
            slots.insert(0, '{oracle_type="NUMBER", direction="RETURN", bind_name="result"}')
        lines.extend(["args = [" + ", ".join(slots) + "]",
                      'params = [{name="id", type="integer", required=true}]'])
    elif member == "SCALAR_FN":
        lines += ['output = {scalar=true}', 'args = [{oracle_type="NUMBER", direction="RETURN", bind_name="value"}]']
    elif member in {"OUT_PROC", "IO_PROC", "CURSOR_PROC"}:
        ty = "REF_CURSOR" if member == "CURSOR_PROC" else "NUMBER"
        direction = "IN_OUT" if member == "IO_PROC" else "OUT"
        lines.append(f'args = [{{oracle_name="P_VALUE", oracle_type="{ty}", direction="{direction}", bind_name="value"}}]')
        if member == "IO_PROC":
            lines.append('params = [{name="value",type="integer",required=true}]')
    elif member == "PRINT_PROC":
        lines.append('output = {dbms_output={enabled=true,max_lines=1,max_bytes=64}}')
    path = directory / (tool + ".toml")
    path.write_text("\n".join(lines) + "\n")
    return path


def sign(binary, env, path):
    subprocess.run([str(binary), "sign-tool", str(path), "--write"], env=env,
                   check=True, stdout=subprocess.DEVNULL, timeout=30)


def custom_tool_proof_vs_behaviour_differential(driver, before, after, proof):
    observed = set()
    if after["processed"] > before["processed"] or after["rows"] != before["rows"]:
        observed.add("Dml")
    if after["tables"] != before["tables"]:
        observed.add("Ddl")
    if after["sequence"] != before["sequence"]:
        observed.add("SequenceAdvance")
    driver.require(after["processed"] >= before["processed"], "lost the fixture SQL cursor during observation")
    driver.require(isinstance(proof, dict) and proof.get("contract") == "RoutineEffectsV1"
                   and isinstance(proof.get("effects"), list) and observed <= set(proof["effects"]),
                   "observed effects exceed the package proof")
    return sorted(observed)


def differential_selftest(driver):
    baseline = {"processed": 0, "rows": [], "tables": [], "sequence": 1}
    for effect, change in (("Dml", {"processed": 1}), ("Ddl", {"tables": ["W4_TEST"]}),
                           ("SequenceAdvance", {"sequence": 2})):
        after = {**baseline, **change}
        proof = {"contract": "RoutineEffectsV1", "effects": [effect]}
        driver.require(custom_tool_proof_vs_behaviour_differential(driver, baseline, after, proof) == [effect],
                       "package differential missed the independent observation")
        try:
            custom_tool_proof_vs_behaviour_differential(driver, baseline, after, {**proof, "effects": []})
        except driver.DriverError:
            continue
        raise driver.DriverError(f"a {effect} observation passed without its proof")


class PackageLane:
    def __init__(self, driver, cases, binary, lane, transport, fixture_id, connection, settings, env, work, secret):
        self.driver, self.binary, self.connection = driver, binary, connection
        self.lane, self.transport, self.client = lane, transport, None
        self.owner = "W4O_" + fixture_id
        self.sequence = "SEQ_W4_" + fixture_id
        self.marker = "W4_MASK_" + secrets.token_hex(18)
        self.marker_seen = threading.Event()
        driver.require(re.fullmatch(r"W4O_W4[0-9]{4}[A-F0-9]{6}", self.owner), "invalid package fixture owner")
        self.profile = lane + "_owner_rw"
        self.masked_profile = lane + "_package_masked"
        self.current_profile = self.profile
        directory = work / transport / "package-tools"
        directory.mkdir()
        state = work / transport / "package-state"
        self.audit = state / "oraclemcp/audit/audit.jsonl"
        port = driver.pick_port()
        config = work / transport / "package-profiles.toml"
        audience = driver.write_lab_config(config, lane, settings["dsn"], port, owner=self.owner)
        with config.open("a") as out:
            out.write(f'\n[[profiles]]\nname="{self.masked_profile}"\nconnect_string="{settings["dsn"]}"\n'
                      f'username="{self.owner}"\ncredential_ref="env:W4_OWNER_PASSWORD"\nmax_level="ADMIN"\n'
                      'default_level="READ_ONLY"\n[profiles.masking]\nmask_unknown_default=true\n'
                      '[[profiles.masking.rules]]\ncolumn_match={column="SECRET_TEXT"}\naction="mask"\ntag="w4.synthetic.mask"\n')
        self.env = {**env, "ORACLEMCP_TOOLS_DIR": str(directory), "ORACLEMCP_CONFIG": str(config),
                    "XDG_STATE_HOME": str(state), "ORACLEMCP_CUSTOM_TOOLS_HMAC_KEY": secrets.token_hex(32)}
        tools = sorted({case["tool"] for case in cases})
        members = {tool: MEMBERS[tool] for tool in tools}
        routines = {value[0]: value[1:] for value in members.values()}
        owner = self.owner
        statements = [
            f"CREATE TABLE {owner}.W4_PKG_ROWS (ID NUMBER PRIMARY KEY)",
            f"CREATE TABLE {owner}.W4_PKG_MASK (SECRET_TEXT VARCHAR2(100))",
        ]
        # ALL_DEPENDENCIES is per package. A refused SYS dependency in a
        # sibling fixture must not change the proof of the pure function.
        for member, (signature, body) in routines.items():
            qualified = f"{owner}.W4_PACKAGE_{member}"
            statements.extend([f"CREATE PACKAGE {qualified} AUTHID DEFINER AS {signature}; END;",
                               f"CREATE PACKAGE BODY {qualified} AS {signature} IS {body.format(owner=owner)} END;"])
        driver.apply_setup(connection, [{"sql": statement} for statement in statements])
        connection.cursor().execute(f"INSERT INTO {owner}.W4_PKG_MASK VALUES (:1)", [self.marker])
        connection.commit()
        initial_state = self.snapshot()
        driver.require(initial_state["sequence"] == 100, "package sequence observer must start before its first NEXTVAL")
        ids = dict(connection.cursor().execute(
            "SELECT procedure_name,subprogram_id FROM all_procedures WHERE owner=:1 AND object_name='W4_PACKAGE_' || procedure_name "
            "AND procedure_name IS NOT NULL", [owner]).fetchall())
        driver.require(ids.keys() == routines.keys(), "fixture package subprograms differ")
        objects = connection.cursor().execute(
            "SELECT object_name,object_type,status FROM all_objects WHERE owner=:1 "
            "AND SUBSTR(object_name,1,11)='W4_PACKAGE_' AND object_type IN ('PACKAGE','PACKAGE BODY')",
            [owner]).fetchall()
        driver.require(set(objects) == {(f"W4_PACKAGE_{member}", kind, "VALID")
                                        for member in routines for kind in ("PACKAGE", "PACKAGE BODY")},
                       "package fixture specification or body is invalid")
        if "CLOCK_PROC" in routines:
            deps = connection.cursor().execute(
                "SELECT DISTINCT referenced_type FROM all_dependencies WHERE owner=:1 "
                "AND name='W4_PACKAGE_CLOCK_PROC' AND type='PACKAGE BODY' "
                "AND referenced_owner='SYS' AND referenced_name='DBMS_UTILITY'", [owner]).fetchall()
            driver.require(deps == [("PACKAGE",)], "unloaded SYS dependency absent from the valid fixture")
        self.pins = {}
        unsigned_findings = []
        for tool, (member, _, _) in members.items():
            if tool == UNSIGNED:
                # An unsigned package is fatal at startup. Keep that deliberate
                # failure away from the service used by the signed cases.
                unsigned_dir = directory.parent / "unsigned-package"
                unsigned_dir.mkdir()
                write_definition(unsigned_dir, tool, owner, member, ids[member], "0" * 64)
                unsigned_env = {**self.env, "ORACLEMCP_TOOLS_DIR": str(unsigned_dir)}
                unsigned_findings = doctor_findings(binary, unsigned_env, self.profile)
                attempt = subprocess.run([str(binary), "serve", "--allow-no-auth", "--profile", self.profile],
                                         stdin=subprocess.DEVNULL, capture_output=True, env=unsigned_env,
                                         timeout=30)
                driver.require(attempt.returncode != 0, "unsigned package service started")
            else:
                path = write_definition(directory, tool, owner, member, ids[member], "0" * 64)
                sign(binary, self.env, path)
        initial = doctor_findings(binary, self.env, self.profile)
        for finding in initial:
            if finding["reason"] != "closure_hash_mismatch":
                continue
            tool = finding["name"]
            pin = finding["observed_sha256"]
            driver.require(tool in members and tool not in self.pins and re.fullmatch("[0-9a-f]{64}", pin),
                           "ambiguous package fixture fingerprint")
            member = members[tool][0]
            self.pins[tool] = pin
            sign(binary, self.env, write_definition(directory, tool, owner, member, ids[member], pin))
        self.findings = doctor_findings(binary, self.env, self.profile) + unsigned_findings
        self.masked_findings = (doctor_findings(binary, self.env, self.masked_profile)
                                if any(tool in MASKED for tool in tools) else [])
        driver.require(self.snapshot() == initial_state, "package activation changed the database")
        self.client = (driver.StdioClient(binary, self.profile, self.env, observe=self.observe) if transport == "stdio" else
                       driver.HttpClient(binary, self.profile, self.env, port, secret, audience, observe=self.observe))
        try:
            driver.initialize(self.client)
        except BaseException:
            self.client.close()
            raise

    def close(self):
        self.client.close()
        for reader in self.client.readers:
            reader.join(5)
            self.driver.require(not reader.is_alive(), "package service output did not drain")
        self.driver.require(not self.marker_seen.is_set(), "package canary appeared in service output")

    def observe(self, data):
        if self.marker.encode() in (data if isinstance(data, bytes) else data.encode()):
            self.marker_seen.set()

    def call(self, tool, arguments):
        reply = self.client.rpc("tools/call", {"name": tool, "arguments": arguments})
        self.driver.verify_envelope(reply)
        return reply

    def wrapper_cursors(self, tool):
        member = MEMBERS[tool][0]
        target = f'"{self.owner}"."W4_PACKAGE_{member}"."{member}"('
        count, executions = self.connection.cursor().execute(
            "SELECT COUNT(DISTINCT sql_id), NVL(SUM(executions),0) FROM v$sql "
            "WHERE parsing_schema_name=:1 AND command_type=47 AND INSTR(sql_text,:2)>0",
            [self.owner, target]).fetchone()
        return int(count), int(executions)

    def verify_ddl_session_retired(self, elevation_records, execution_records):
        require = self.driver.require
        primary_records = [r for r in elevation_records
                           if r["tool"] == "oracle_set_session_level" and r["outcome"] == "SUCCEEDED"]
        require(len(primary_records) == 1, "DDL case lacks an unambiguous primary-session step-up")
        require([r["outcome"] for r in execution_records] == ["PENDING", "SUCCEEDED"],
                "DDL case lacks its ordered execution audit pair")
        primary_record, = primary_records
        pending, succeeded = execution_records
        require(primary_record["seq"] < pending["seq"] < succeeded["seq"] and primary_record.get("subject")
                and primary_record["subject"] == pending["subject"] == succeeded["subject"]
                and pending.get("statement_digest") and pending["statement_digest"] == succeeded.get("statement_digest"),
                "DDL execution audit pair does not match the step-up subject and confirmed statement")

        def identity(record):
            evidence = record.get("db_evidence") or {}
            require(record.get("signature") and evidence.get("availability") == "captured"
                    and evidence.get("session_user") == self.owner and evidence.get("instance_name")
                    and evidence.get("sid") and evidence.get("serial_number"),
                    "DDL audit lacks a signed fixture session identity")
            return evidence["instance_name"], int(evidence["sid"]), int(evidence["serial_number"])

        primary, execution = identity(primary_record), identity(pending)
        require(identity(succeeded) == execution, "DDL execution session changed across its audit pair")
        require(primary != execution, "DDL ran on the primary session")
        sessions = self.connection.cursor().execute(
            "SELECT i.instance_name,s.sid,s.serial# FROM gv$session s JOIN gv$instance i ON i.inst_id=s.inst_id "
            "WHERE (i.instance_name,s.sid,s.serial#) IN ((:1,:2,:3),(:4,:5,:6))",
            (*primary, *execution)).fetchall()
        require(sessions.count(primary) == 1, "primary session missing after one-shot DDL")
        require(execution not in sessions, "one-shot DDL execution session still present after response")
        return {"primary_audit_seq": primary_record["seq"], "pending_audit_seq": pending["seq"],
                "terminal_audit_seq": succeeded["seq"], "primary_sessions_after": sessions.count(primary),
                "execution_sessions_after": sessions.count(execution)}

    def snapshot(self):
        # The isolated schema has exactly one observed DML statement. V$SQL retains
        # its execution and row counts across rollback. The harness query uses binds.
        cur = self.connection.cursor()
        processed, = cur.execute(
            "SELECT NVL(SUM(rows_processed),0) FROM v$sql WHERE parsing_schema_name=:1 "
            "AND UPPER(sql_text) LIKE :2",
            [self.owner, f"INSERT INTO {self.owner}.W4_PKG_ROWS%"]).fetchone()
        tables = cur.execute("SELECT object_name FROM all_objects WHERE owner=:1 AND object_type='TABLE' "
                             "AND object_name IN ('W4_PKG_CREATED','W4_PKG_MIXED','W4_PKG_VARIABLE') "
                             "ORDER BY object_name", [self.owner]).fetchall()
        sequence, = cur.execute("SELECT last_number FROM all_sequences WHERE sequence_owner=:1 "
                                "AND sequence_name=:2", [self.owner, self.sequence]).fetchone()
        transactions, = cur.execute("SELECT COUNT(*) FROM v$transaction t JOIN v$session s ON s.taddr=t.addr "
                                    "WHERE s.username=:1", [self.owner]).fetchone()
        return {"processed": int(processed), "tables": [name for name, in tables],
                "rows": self.driver.db_rows(self.connection, f"SELECT ID FROM {self.owner}.W4_PKG_ROWS ORDER BY ID"),
                "sequence": int(sequence), "transactions": int(transactions)}

    def run(self, case):
        d, tool = self.driver, case["tool"]
        args = case["call"]["arguments"]
        started = time.monotonic()
        reason = case["expect"]["json_subset"].get("reason")
        operation = "activation" if reason else "invocation"
        row = {"case_id": case["case_id"], "test_id": case.get("test_id", case["case_id"]),
               "tool": tool, "level": case["level"], "operation": operation,
               "transport": self.transport, "lane": self.lane,
               "input_sha256": d.sha256({"tool": tool, "operation": operation, "arguments": args}),
               "expected": case["expect"], "verdict": "fail"}
        try:
            dropped = self.call("oracle_set_session_level", {"action": "drop"})
            d.verify_expect({"json_subset": {"session": {"current_level": "READ_ONLY"}}}, dropped, None)
            profile = self.masked_profile if tool in MASKED else self.profile
            if self.current_profile != profile:
                switched = self.call("oracle_switch_profile", {"profile": profile})
                d.require(d.tool_payload(switched).get("isError") is not True, "package profile switch failed")
                self.current_profile = profile
            before = self.snapshot()
            d.require(before["sequence"] == 100, "package sequence observer has already allocated its first cache")
            findings = self.masked_findings if tool in MASKED else self.findings
            checks = [f for f in findings if f["name"] == tool]
            if reason:
                matching = [f for f in checks if f["reason"] == reason]
                d.require(len(matching) == 1, f"expected {reason} for {tool}, got {checks}")
                match = matching[0]
                d.require(d.deep_subset(case["expect"]["json_subset"], match), "wrong package activation refusal")
                d.elevate(self.client, case["level"])
                d.require(tool not in d.list_tools(self.client), "refused fixture advertised a tool")
                d.require(self.snapshot() == before, "refused fixture changed database state")
                d.require(self.wrapper_cursors(tool) == (0, 0), "refused fixture reached an Oracle PL/SQL cursor")
                d.require(not any(r["tool"] == tool and r["outcome"] in {"PENDING", "SUCCEEDED", "ROLLED_BACK"}
                                  for r in d.audit_records(self.audit)), "refused fixture has execution audit records")
                if tool in MASKED:
                    report = subprocess.run([str(self.binary), "--json", "audit", "report", str(self.audit)],
                                            env=self.env, capture_output=True, timeout=60, check=True)
                    d.require(json.loads(report.stdout).get("verification") == "verified", "unverified package audit report")
                    self.observe(report.stdout)
                    self.observe(report.stderr)
                    self.observe(self.audit.read_bytes())
                    d.require(not self.marker_seen.is_set(), "masked package canary found in output or audit")
                row["actual"] = match
            else:
                if case["level"] != "READ_ONLY":
                    d.elevate(self.client, "READ_ONLY" if case["level"] == "READ_WRITE" else "READ_WRITE")
                    below = self.call(tool, args)
                    d.verify_expect({"json_subset": {"error_class": "CHALLENGE_REQUIRED",
                                                     "statement_outcome": "not_started"}}, below, None)
                    d.require(self.snapshot() == before, "below-level request changed the database")
                elevation_start = len(d.audit_records(self.audit))
                d.elevate(self.client, case["level"])
                d.require(tool in d.list_tools(self.client), f"missing signed tool {tool}, findings {checks}")
                elevated_records = d.audit_records(self.audit)
                start = len(elevated_records)
                reply = self.call(tool, args)
                if case["level"] != "READ_ONLY":
                    d.verify_expect({"json_subset": {"status": "confirmation_required",
                                                     "required_level": case["level"]}}, reply, None)
                    preview = d.tool_payload(reply)["structuredContent"]
                    d.require(self.snapshot() == before, "package preview changed the database")
                    reply = self.call(tool, {**args, "confirm": preview["confirmation_token"]})
                d.verify_expect(case["expect"], reply, None)
                actual = d.tool_payload(reply)["structuredContent"]
                records = [r for r in d.audit_records(self.audit)[start:] if r["tool"] == tool]
                if tool == "w4_pkg_create":
                    row["one_shot_session"] = self.verify_ddl_session_retired(
                        elevated_records[elevation_start:], records)
                after = self.snapshot()
                proof = actual["routine_effects"]
                observed = custom_tool_proof_vs_behaviour_differential(d, before, after, proof)
                delta = after["processed"] - before["processed"]
                new_tables = set(after["tables"]) - set(before["tables"])
                d.require(delta == int(tool == "w4_pkg_insert") and not after["rows"]
                          and before["sequence"] == after["sequence"]
                          and before["transactions"] == after["transactions"] == 0
                          and set(before["tables"]) <= set(after["tables"])
                          and new_tables == ({"W4_PKG_CREATED"} if tool == "w4_pkg_create" else set()),
                          f"unexpected package effects: before {before}, after {after}")
                d.require(all(any(d.deep_subset(expected, r) for r in records) for expected in case["audit_expect"]),
                          "package audit lacks the required terminal outcome")
                for r in records:
                    evidence = (r.get("db_evidence") or {}).get("custom_tool") or {}
                    d.require(evidence.get("name") == tool and evidence.get("closure_sha256") == self.pins[tool],
                              f"package audit record {r['seq']} lacks its signed closure")
                d.require(not self.marker_seen.is_set(), "package fixture canary appeared in service output")
                row.update(actual=d.scrub(actual), proven=proof, observed=observed,
                           db_before=before, db_after=after)
            d.require(d.audit_verify(self.binary, self.audit, self.env), "package audit chain failed")
            d.verify_case_rereads(self.connection, case, row)
            row["verdict"] = "pass"
        except Exception as exc:
            row["error"] = str(exc)[:600] or type(exc).__name__
        finally:
            row["duration_ms"] = round((time.monotonic() - started) * 1000)
        return row
