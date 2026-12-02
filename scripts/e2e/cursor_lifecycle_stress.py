#!/usr/bin/env python3
"""External MCP cursor stress on the existing loopback W4 Oracle labs.

The lab admin samples V$OPEN_CURSOR and V$SESSTAT and restores OPEN_CURSORS
in the selected lab PDB. The default workload checks for flat cursor use
after three warmup connection descriptions. --explain checks a refusal and
three rolled-back plans on one run-owned session with the W4 dictionary grant.
"""

import argparse
import collections
import contextlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent / "w4"))
from driver import StdioClient, tool_payload
from fixture import CONFIG, connect_admin, load_lane


class StressClient(StdioClient):
    def _drain(self):
        for line in self.process.stderr:
            self.stderr_tail.append(line.rstrip())
            sys.stderr.write(line)
            sys.stderr.flush()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def emit(**record):
    print(json.dumps(record), flush=True)


def call(client, tool, arguments, refusal=False):
    payload = tool_payload(client.rpc("tools/call", {"name": tool, "arguments": arguments}))
    data = payload.get("structuredContent", {})
    require("ORA-01000" not in json.dumps(payload), f"{tool}: ORA-01000: {data}")
    require(bool(payload.get("isError")) == refusal, f"{tool}: unexpected result: {data}")
    if tool == "oracle_connection_info":
        require(data.get("connected") is True, "connection description lost its Oracle session")
        require(data.get("connection", {}).get("backend") == "rust_oracle",
                "cursor regression requires driver-cx, without an alternate backend")
    return data


def sample(admin, sid, serial, client_tag, iteration, mix, bound):
    with admin.cursor() as cur:
        current = cur.execute("SELECT sid, serial# FROM v$session WHERE client_identifier=:1",
                              [client_tag]).fetchall()
        require(current == [(sid, serial)], "served Oracle session vanished, reconnected, or multiplied")
        opened = int(cur.execute("""SELECT s.value FROM v$sesstat s
            JOIN v$statname n ON n.statistic#=s.statistic#
            WHERE s.sid=:1 AND n.name='opened cursors current'""", [sid]).fetchone()[0])
        listed = cur.execute("SELECT COUNT(*) FROM v$open_cursor WHERE sid=:1", [sid]).fetchone()[0]
        types = dict(cur.execute("SELECT cursor_type, COUNT(*) FROM v$open_cursor WHERE sid=:1 GROUP BY cursor_type", [sid]).fetchall())
    emit(iteration=iteration, tool_mix=dict(mix), sid=sid, serial=serial,
         open_cursors=opened, v_open_cursor=listed, cursor_types=types, error=None)
    require(opened <= bound, f"opened cursors current {opened} exceeds cache + 8 ({bound})")
    return opened


@contextlib.contextmanager
def explain_fixture(admin):
    user = "OMCP_CURSOR_" + secrets.token_hex(6).upper()
    password = secrets.token_hex(15)
    with admin.cursor() as cur:
        cur.execute(f'CREATE USER {user} IDENTIFIED BY "{password}" QUOTA 4M ON USERS')
        try:
            cur.execute(f"GRANT CREATE SESSION, CREATE TABLE TO {user}")
            # Same dictionary visibility as the documented W4 owner profile.
            cur.execute(f"GRANT SELECT ANY DICTIONARY TO {user}")
            cur.execute(f"CREATE TABLE {user}.CURSOR_INPUT (ID NUMBER)")
            yield user, password
        finally:
            # The writable stdio broker outlives its last client for an idle
            # minute. Wait only for this account, after all samples are final.
            deadline = time.monotonic() + 75
            while cur.execute("SELECT COUNT(*) FROM v$session WHERE username=:1", [user]).fetchone()[0]:
                require(time.monotonic() < deadline, "cursor fixture broker did not disconnect")
                time.sleep(1)
            cur.execute(f"DROP USER {user} CASCADE")
            remaining = cur.execute("""SELECT
                (SELECT COUNT(*) FROM dba_users WHERE username=:1),
                (SELECT COUNT(*) FROM dba_objects WHERE owner=:1) FROM dual""", [user, user]).fetchone()
            require(remaining == (0, 0), "cursor fixture teardown incomplete")
            emit(fixture_users=remaining[0], fixture_objects=remaining[1])


def explain_regression(client, admin, user, sid, serial, tag, bound):
    sql = f"SELECT ID FROM {user}.CURSOR_INPUT"
    counts = collections.Counter()
    sample(admin, sid, serial, tag, 0, counts, bound)
    refusal = call(client, "oracle_explain_plan", {"sql": sql}, refusal=True)
    require("allow_plan_table_write" in json.dumps(refusal), "unexpected diagnostic-write refusal")
    counts["refused_explain"] += 1
    step = {"level": "READ_WRITE", "ttl_seconds": 300}
    preview = call(client, "oracle_set_session_level", step)
    token = preview.get("confirmation", {}).get("confirm")
    require(isinstance(token, str) and token, "missing READ_WRITE confirmation")
    changed = call(client, "oracle_set_session_level", {**step, "execute": True, "confirm": token})
    require(changed.get("changed") is True, "READ_WRITE step-up failed")
    for iteration in range(1, 4):
        plan = call(client, "oracle_explain_plan", {"sql": sql, "allow_plan_table_write": True})
        require(plan.get("diagnostic_write", {}).get("rolled_back") is True
                and "CURSOR_INPUT" in json.dumps(plan.get("plan")), "missing rolled-back fixture plan")
        counts["explain"] += 1
        # Give pending driver closes a real round trip. Only the independent
        # observer samples the target's handles; Oracle's SESSION CURSOR CACHED
        # entries are not client-owned OPEN handles.
        call(client, "oracle_connection_info", {})
        with admin.cursor() as cur:
            retained = cur.execute("""SELECT COUNT(*) FROM v$open_cursor
                WHERE sid=:1 AND cursor_type='OPEN' AND
                  (UPPER(sql_text) LIKE 'SELECT PLAN_TABLE_OUTPUT FROM TABLE(SYS.DBMS_XPLAN.DISPLAY(%'
                   OR UPPER(sql_text) LIKE 'SELECT ID, OPERATION, OPTIONS, OBJECT_OWNER, OBJECT_NAME,%')""",
                                   [sid]).fetchone()[0]
        emit(iteration=iteration, retained_plan_read_handles=retained)
        sample(admin, sid, serial, tag, iteration, counts, bound)
        require(retained == 0, f"{retained} completed plan read handles remain OPEN")
    emit(case="cursor_closed_on_explain", outcome="pass", tool_mix=dict(counts))


def run(args):
    settings = load_lane(CONFIG, args.lane)
    admin, _version = connect_admin(args.lane, settings)
    with contextlib.closing(admin), contextlib.ExitStack() as stack:
        if args.explain:
            user, password = stack.enter_context(explain_fixture(admin))
        else:
            user, password = describe_credentials()
        run_session(args, settings, admin, user, password)


def describe_credentials():
    password = os.environ.get("ORACLEMCP_TEST_PASSWORD")
    if password is None:
        ci = Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml"
        password = re.search(r"APP_USER_PASSWORD: (\S+)", ci.read_text())[1]
    user = os.environ.get("ORACLEMCP_TEST_USER", "E2E_ORACLE")
    return user, password


def run_session(args, settings, admin, user, password):
    root = Path(tempfile.mkdtemp(prefix="oraclemcp-cursor-"))
    client_tag = "CURSOR_STRESS_" + secrets.token_hex(12).upper()
    config = root / "profiles.toml"
    config.write_text(f'''schema_version = 2
default_profile = "cursor_stress"
[[profiles]]
name = "cursor_stress"
connect_string = "{settings['dsn']}"
username = "{user}"
credential_ref = "env:CURSOR_STRESS_PASSWORD"
max_level = "READ_WRITE"
default_level = "READ_ONLY"
[profiles.session_identity]
client_identifier = "{client_tag}"
[profiles.pool]
min_idle = 0
max_size = 1
statement_cache_size = {args.statement_cache_size}
''')
    env = {k: v for k, v in os.environ.items() if not k.startswith("ORACLEMCP_RIG_L1_")}
    env.update(ORACLEMCP_CONFIG=str(config), XDG_STATE_HOME=str(root / "state"),
               ORACLEMCP_AUDIT_KEY=secrets.token_hex(32), CURSOR_STRESS_PASSWORD=password,
               RUST_LOG=os.environ.get("RUST_LOG", "warn"))
    client = None
    previous = None
    try:
        with admin.cursor() as cur:
            previous = int(cur.execute("SELECT value FROM v$parameter WHERE name='open_cursors'").fetchone()[0])
            if args.open_cursors is not None:
                cur.execute(f"ALTER SYSTEM SET open_cursors={args.open_cursors} SCOPE=MEMORY")
        client = StressClient(args.binary.resolve(), "cursor_stress", env)
        reply = client.rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "cursor-stress", "version": "1"}})
        require("result" in reply, f"initialize failed: {reply}")
        client.notify("notifications/initialized")
        call(client, "oracle_connection_info", {})
        with admin.cursor() as cur:
            sessions = cur.execute("SELECT sid, serial# FROM v$session WHERE client_identifier=:1",
                                   [client_tag]).fetchall()
            require(len(sessions) == 1, "expected exactly one tagged served Oracle session")
            sid, serial = sessions[0]
        for _ in range(3):
            call(client, "oracle_connection_info", {})
        if args.explain:
            explain_regression(client, admin, user, sid, serial, client_tag, args.statement_cache_size + 8)
            return
        counts = collections.Counter()
        peak = sample(admin, sid, serial, client_tag, 0, counts, args.statement_cache_size + 8)
        baseline = peak
        for iteration in range(1, args.iterations + 1):
            call(client, "oracle_connection_info", {})
            counts["oracle_connection_info"] += 1
            if iteration % args.sample_every == 0 or iteration == args.iterations:
                opened = sample(admin, sid, serial, client_tag, iteration, counts,
                                args.statement_cache_size + 8)
                require(opened <= baseline, f"connection descriptions grew cursors from {baseline} to {opened}")
                peak = max(peak, opened)
        emit(case="cursor_describe_no_reconnect",
             outcome="pass", iterations=args.iterations, warmup_calls=3, lane=args.lane,
             baseline_open_cursors=baseline, peak_open_cursors=peak,
             session_replacements=0, tool_mix=dict(counts))
    finally:
        try:
            if client is not None:
                client.close()
        finally:
            if previous is not None:
                with admin.cursor() as cur:
                    cur.execute(f"ALTER SYSTEM SET open_cursors={previous} SCOPE=MEMORY")
                    actual = int(cur.execute("SELECT value FROM v$parameter WHERE name='open_cursors'").fetchone()[0])
                require(actual == previous, "OPEN_CURSORS restoration failed")
                emit(lane=args.lane, restored_open_cursors=actual)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--explain", action="store_true", help="check cursor retirement on a run-owned EXPLAIN")
    parser.add_argument("--lane", choices=("free23", "xe21", "xe18"), default="free23")
    parser.add_argument("--iterations", type=int, default=2000)
    parser.add_argument("--sample-every", type=int, default=50)
    parser.add_argument("--open-cursors", type=int, default=64)
    parser.add_argument("--statement-cache-size", type=int, default=50)
    args = parser.parse_args()
    require(args.iterations > 0 and args.sample_every > 0, "iteration/sample counts must be positive")
    try:
        run(args)
    except Exception as error:
        emit(case="cursor_closed_on_explain" if args.explain else "cursor_describe_no_reconnect",
             outcome="fail", error=str(error))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
