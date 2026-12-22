#!/usr/bin/env python3
"""External, raw-wire W4 MCP tool matrix against disposable Oracle lab lanes.

The client uses only the Python standard library for MCP. python-oracledb is
used separately to probe Oracle capabilities and re-read mutated state.
"""

import argparse
import base64
import collections
import concurrent.futures
import contextlib
import copy
import datetime
import decimal
import array
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import queue
import re
import secrets
import select
import socket
import subprocess
import sys
import threading
import time
import tempfile
import tomllib
import types

from fixture import (admin_password, connect_admin, kill_session_sql, limited_name, load_lane, new_run_id,
                     set_flashback_grant, setup as fixture_setup, teardown as fixture_teardown)
from scrub import scrub
import aliases
import custom_tools
import grant_relations
import impact
import plsql


ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
PROTOCOL = "2025-11-25"
MAX_RESPONSE_BYTES = 1_048_576
CAPABILITIES = HERE / "capabilities.json"
CASES = HERE / "cases"
MANIFEST = ROOT / "scripts/e2e/cases/validate_manifest.py"
RELEASE_MANIFEST = ROOT / "scripts/e2e/cases/release_0_12.json"
CASE_FIELDS = {"case_id", "tool", "level", "transports", "requires", "setup",
               "call", "expect", "db_reread", "audit_expect", "on_unsupported"}
OPTIONAL_CASE_FIELDS = {"setup_phase", "setup_ready_sql", "profile_variant", "audit_zero_executions",
                        "steps", "expect_by_version", "cleanup", "cleanup_reread", "plan_contains", "row_contains",
                        "finding_row_contains", "runtime_retention_probe", "flashback_grant_owner",
                        "environment_skips", "skip_when_capability_missing", "runtime_awr_probe", "audit_optional_prefix", "test_id",
                        "name_alias_matrix", "mask_certificate_audit", "catalog_rows_positive", "view_proof_audit",
                        "runtime_timeout_probe", "conditional_ddl", "runtime_preview_rate_probe"}
FLASHBACK_OWNER_PROFILES = {
    "w4_diff_as_of_scn_detects_change": "synthetic_owner_rw",
    "w4_impact_rows_read_only_estimate": "synthetic_owner",
    "w4_impact_token_scn_advance_accepted": "synthetic_owner_rw",
    "w4_impact_bind_redaction_canary": "synthetic_owner_rw",
}
PROFILE_VARIANTS = {"masked", "synthetic_raw", "synthetic_owner", "synthetic_owner_rw", "synthetic_owner_compile", "synthetic_cross_rw",
                    "synthetic_cross_rw_no_dictionary", "synthetic_cross_rw_strict", "synthetic_cross_security",
                    "synthetic_cross_security_strict", "protected", "capped_rw", "synthetic_licensed",
                    "trusted_views", "short_admin", "synthetic_owner_short", "synthetic_owner_policy"}
# The run-owned sql_policy profile pins exact rules to these W13 cases' tables.
POLICY_GRANT_CASES = {"w4_request_grant_policy_require_level_holds": "GO_PRL_",
                      "w4_request_grant_policy_and_grant_predicates_conjoined": "GO_PPC_",
                      "w4_request_grant_mr_rewrite_subset_of_p": "GO_MRS_"}
# The require_predicate fragment each policy case's rule carries: the profile writer and the
# rewrite_subset relation (its Q) both read it from here.
POLICY_GRANT_PREDICATES = {"w4_request_grant_policy_and_grant_predicates_conjoined": "ID <= 102",
                           "w4_request_grant_mr_rewrite_subset_of_p": "ID <= 16"}
# W13 grant cases whose ids lack the w4_request_grant_ prefix.
W13_GRANT_CASES = {"w4_execute_read_only_visible_without_grant_refused"}
# OAuth scope strings the synthetic HTTP issuer may narrow a single request to.
OAUTH_STEP_SCOPES = {"oracle:read", "oracle:read oracle:write", "oracle:read oracle:ddl",
                     "oracle:read oracle:admin"}
DEPENDENCY_TIMEOUT_CASE = "w4_impact_decisive_timeout_ddl_refused"
LEVELS = ("READ_ONLY", "READ_WRITE", "DDL", "ADMIN")
# A multi-step case captures structured values from one step and feeds them
# to later ones (a confirmation token from a preview, for example).
CAPTURE = re.compile(r"\$\{cap:([a-z][a-z0-9_]{0,31})\}")
EXPECT_KINDS = {"rows", "error_class", "error_classes", "json_subset", "golden", "goldens"}
CURRENT_SESSION = object()


class DriverError(RuntimeError):
    pass


RETENTION_SOURCE_SKIP = "RETENTION_SOURCE_NEWER_THAN_EXPIRED_SCN"
RETENTION_HISTORY_SKIP = "RETENTION_SCN_HISTORY_UNAVAILABLE"
RETENTION_SKIP_CODES = [RETENTION_SOURCE_SKIP, RETENTION_HISTORY_SKIP]
AWR_SKIP_CODES = ["AWR_LICENSE_NOT_ATTESTED", "AWR_PACK_NOT_ENABLED", "AWR_CATALOG_UNAVAILABLE", "AWR_NO_SNAPSHOTS",
                  "AWR_NO_SQL_HISTORY", "AWR_TOP_SQL_HAS_NO_PLAN_HISTORY"]


class EnvironmentSkip(DriverError):
    def __init__(self, reason):
        super().__init__(reason["message"])
        self.reason = reason


def require(condition, message):
    if not condition:
        raise DriverError(message)


def compact(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def sha256(value):
    return hashlib.sha256(compact(value).encode()).hexdigest()


def expand_case(value, run_id, transport, lane=None, cross=None):
    if cross is None:
        limited = isinstance(value, dict) and value.get("profile_variant") == "synthetic_cross_rw_no_dictionary"
        cross = limited_name(run_id) if limited else "W4X_" + run_id
    replacements = {"${run_id}": run_id, "${owner}": "W4O_" + run_id,
                    "${cross}": cross, "${transport}": transport}
    if lane is not None:
        # Version-specific output (DBMS_METADATA DDL text) has one golden per lane.
        replacements["${lane}"] = lane
        if lane != "offline":
            replacements["${project_root}"] = str(plsql_project_path(run_id, transport, lane))
    if isinstance(value, str):
        if value.startswith("${plsql_"):
            return plsql.expand_fixture(sys.modules[__name__], value, run_id, transport, lane)
        if value == "${http_transport}":
            return transport == "http"
        for key, replacement in replacements.items():
            value = value.replace(key, replacement)
        # ${cap:name} is filled at run time from an earlier step's capture.
        require("${" not in CAPTURE.sub("", value), "unresolved W4 case placeholder")
        return value
    if isinstance(value, list):
        return [expand_case(item, run_id, transport, lane, cross) for item in value]
    if isinstance(value, dict):
        return {key: expand_case(item, run_id, transport, lane, cross) for key, item in value.items()}
    return value


def fill_captures(value, captures):
    """Substitute ${cap:name} from earlier steps; an unknown capture fails the case."""
    if isinstance(value, str):
        whole = CAPTURE.fullmatch(value)
        if whole:
            require(whole.group(1) in captures, f"capture {whole.group(1)} was never recorded")
            return captures[whole.group(1)]

        def replace(match):
            require(match.group(1) in captures, f"capture {match.group(1)} was never recorded")
            require(isinstance(captures[match.group(1)], str),
                    f"capture {match.group(1)} is not a string and cannot be embedded")
            return captures[match.group(1)]
        return CAPTURE.sub(replace, value)
    if isinstance(value, list):
        return [fill_captures(item, captures) for item in value]
    if isinstance(value, dict):
        return {key: fill_captures(item, captures) for key, item in value.items()}
    return value


def json_pointer(document, pointer):
    require(pointer.startswith("/"), f"capture pointer {pointer!r} must start with /")
    node = document
    for raw in pointer[1:].split("/"):
        part = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, list):
            require(part.isdigit() and int(part) < len(node), f"capture pointer {pointer} missing")
            node = node[int(part)]
        else:
            require(isinstance(node, dict) and part in node, f"capture pointer {pointer} missing")
            node = node[part]
    require(node is not None and node != "", f"capture pointer {pointer} resolved to an empty value")
    return node


def freshen_vsql_marker(case):
    markers = [case["call"].get("vsql_absent_marker"), case["call"].get("cancel_marker")]
    queued = case["call"].get("queued_read")
    if queued:
        markers.extend([queued["hold_marker"], queued["expired_marker"]])
    for marker in filter(None, markers):
        require(marker in compact(case["call"]), "V$SQL marker must occur in this case's call")
        fresh = "W4MARK_" + secrets.token_hex(12).upper()
        def replace(value):
            if isinstance(value, str):
                return value.replace(marker, fresh)
            if isinstance(value, list):
                return [replace(item) for item in value]
            if isinstance(value, dict):
                return {key: replace(item) for key, item in value.items()}
            return value
        case = replace(case)
    return case


def deep_subset(expected, actual):
    if isinstance(expected, dict):
        return isinstance(actual, dict) and all(
            key in actual and deep_subset(value, actual[key]) for key, value in expected.items())
    if isinstance(expected, list):
        return isinstance(actual, list) and len(expected) == len(actual) and all(
            deep_subset(left, right) for left, right in zip(expected, actual))
    return expected == actual


def tool_payload(reply):
    require(isinstance(reply, dict), "non-object JSON-RPC response")
    if "error" in reply:
        error = reply["error"]
        return {"isError": True, "structuredContent": error.get("data", error)}
    require(isinstance(reply.get("result"), dict), "missing MCP result object")
    return reply["result"]


def explain_statement_id(reply):
    payload = tool_payload(reply)
    structured = payload.get("structuredContent", {})
    diagnostic = structured.get("diagnostic_write", {})
    statement_id = diagnostic.get("statement_id")
    require(isinstance(statement_id, str)
            and re.fullmatch(r"OMCP_[A-Z0-9]{24}", statement_id) is not None,
            "EXPLAIN did not return its validated server-generated statement id")
    require(diagnostic.get("savepoint") == "OMCP_EXPLAIN_PLAN"
            and diagnostic.get("rolled_back") is True,
            "EXPLAIN response did not attest to savepoint rollback")
    return statement_id


def verify_envelope(reply, descriptor=None):
    require(isinstance(reply, dict) and reply.get("jsonrpc") == "2.0",
            "malformed JSON-RPC envelope")
    require("id" in reply, "JSON-RPC response omitted id")
    require(len(compact(reply).encode()) <= MAX_RESPONSE_BYTES, "MCP response exceeded byte budget")
    if "error" in reply:
        error = reply["error"]
        require(isinstance(error, dict) and type(error.get("code")) is int
                and isinstance(error.get("message"), str),
                "malformed JSON-RPC error")
        data = error.get("data")
        if isinstance(data, dict) and "error_class" in data:
            require(isinstance(data["error_class"], str) and data["error_class"],
                    "malformed JSON-RPC error class")
            verify_refusal_next_steps(data)
        return
    result = reply.get("result")
    require(isinstance(result, dict) and isinstance(result.get("content"), list)
            and type(result.get("isError")) is bool,
            "MCP tool result lacks content/isError")
    if result["isError"]:
        structured = result.get("structuredContent")
        require(isinstance(structured, dict)
                and isinstance(structured.get("error_class"), str)
                and structured["error_class"],
                "typed tool error lacks structured error class")
        verify_refusal_next_steps(structured)
    elif descriptor and isinstance(descriptor.get("outputSchema"), dict):
        schema = descriptor["outputSchema"]
        structured = result.get("structuredContent")
        if schema.get("type") == "object":
            require(isinstance(structured, dict), "outputSchema requires structured object")
        for key in schema.get("required", []):
            require(isinstance(structured, dict) and key in structured,
                    f"outputSchema missing required key {key}")


def verify_refusal_next_steps(structured):
    steps = structured.get("next_steps")
    require(isinstance(steps, list) and steps
            and all(isinstance(step, str) and step.strip() for step in steps),
            "typed refusal needs nonempty safe next_steps")


def golden_path(golden_root, name):
    """Resolve a JSON golden beneath its root, including legacy basenames."""
    require(isinstance(name, str)
            and re.fullmatch(r"(?:[a-zA-Z0-9_.-]+/)*[a-zA-Z0-9_.-]+\.json", name)
            and all(part not in {".", ".."} for part in name.split("/")),
            "unsafe golden filename")
    root = golden_root.resolve()
    path = (root / name).resolve()
    require(path.is_relative_to(root), "golden path escapes root")
    require(path.is_file(), f"golden file {name} is missing")
    return path


def verify_expect(expect, reply, golden_root=None, awr_context=None):
    require(isinstance(expect, dict) and len(EXPECT_KINDS & expect.keys()) == 1,
            "expect needs exactly one rows/error_class/json_subset/golden/goldens selector")
    payload = tool_payload(reply)
    structured = payload.get("structuredContent", {})
    require(isinstance(structured, dict), "structuredContent must be an object")
    if "rows" in expect:
        require(payload.get("isError") is not True, "expected rows but tool refused")
        require(structured.get("rows") == expect["rows"], "ordered rows differ")
    elif "error_class" in expect:
        require(payload.get("isError") is True, "expected typed tool refusal")
        require(structured.get("error_class") == expect["error_class"], "wrong error class")
        if "reason_code" in expect:
            require(structured.get("structured_reason", {}).get("offending_construct") == expect["reason_code"],
                    "wrong structured refusal reason")
        if "ora_code" in expect:
            require(structured.get("ora_code") == expect["ora_code"], "wrong ORA code")
    elif "error_classes" in expect:
        require(payload.get("isError") is True, "expected a typed tool refusal")
        require(structured.get("error_class") in expect["error_classes"],
                "wrong typed refusal class")
    elif "json_subset" in expect:
        expected_error = "error_class" in expect["json_subset"]
        require(payload.get("isError") is expected_error,
                "expected typed JSON refusal" if expected_error else "expected JSON success")
        require(deep_subset(expect["json_subset"], structured), "JSON subset differs")
    elif "golden" in expect:
        require(golden_root is not None, "golden root missing")
        name = expect["golden"]
        golden = json.loads(golden_path(golden_root, name).read_text())
        frozen = (json_pointer(structured, expect["golden_pointer"])
                  if "golden_pointer" in expect else structured)
        require(scrub(frozen) == golden, "scrubbed golden differs")
    else:
        require(golden_root is not None, "golden root missing")
        names = expect["goldens"]
        require(isinstance(names, list) and len(names) == 2,
                "goldens needs exactly the proved rollback and unknown terminal variants")
        goldens = []
        for name in names:
            goldens.append(json.loads(golden_path(golden_root, name).read_text()))
        require(scrub(structured) in goldens,
                "scrubbed result differs from both proved terminal-outcome goldens")
    if "deprecations" in expect:
        require(payload.get("_meta", {}).get("deprecations", []) == expect["deprecations"],
                "exact response deprecation notes differ")
    if "json_keys" in expect:
        require(set(structured) == set(expect["json_keys"]), "exact JSON key set differs")
    if expect.get("awr_timeline_exact"):
        require(awr_context is not None, "AWR expectation needs independent database context")
        verify_awr_timeline(structured, *awr_context)
    return scrub(structured)


def verify_awr_timeline(structured, connection, sql_id, max_points):
    """Compare every served timeline field with an independent historical read."""
    require(structured.get("sql_id") == sql_id, "AWR timeline SQL ID differs from requested cursor")
    rows = connection.cursor().execute('''
        SELECT * FROM (SELECT s.snap_id, s.instance_number,
          TO_CHAR(sn.begin_interval_time,'YYYY-MM-DD"T"HH24:MI:SS.FF6'),
          TO_CHAR(sn.end_interval_time,'YYYY-MM-DD"T"HH24:MI:SS.FF6'),
          s.plan_hash_value, COALESCE(s.optimizer_cost,p.cost)
          FROM dba_hist_sqlstat s JOIN dba_hist_snapshot sn
          ON sn.snap_id=s.snap_id AND sn.dbid=s.dbid AND sn.instance_number=s.instance_number
          LEFT JOIN dba_hist_sql_plan p ON p.dbid=s.dbid AND p.sql_id=s.sql_id
          AND p.plan_hash_value=s.plan_hash_value AND p.id=0
          WHERE s.sql_id=:1 ORDER BY s.snap_id,s.instance_number,s.plan_hash_value)
          WHERE ROWNUM<=:2''', (sql_id, max_points)).fetchall()
    require(rows, "independent AWR read returned no timeline points")
    fields = ("snapshot_id", "instance_number", "snapshot_begin_time", "snapshot_end_time",
              "plan_hash_value", "optimizer_cost")
    expected = [dict(zip(fields, record)) for record in rows]
    require(structured.get("points") == expected, "exact independently read AWR points differ")


def verify_row_contains(reply, expected_row):
    require(isinstance(expected_row, dict) and expected_row,
            "row_contains must be a nonempty object")
    payload = tool_payload(reply)
    require(payload.get("isError") is not True, "row_contains expected a successful tool result")
    rows = payload.get("structuredContent", {}).get("rows")
    require(isinstance(rows, list), "row_contains requires a rows array")
    def matches(row):
        return isinstance(row, dict) and all(
            key in row and (value in row[key] if isinstance(value, str) and isinstance(row[key], str)
                            else row[key] == value)
            for key, value in expected_row.items())
    require(any(matches(row) for row in rows), "rows did not contain the expected row")


def verify_finding_row_contains(reply, expected_row):
    require(isinstance(expected_row, dict) and expected_row,
            "finding_row_contains must be a nonempty object")
    payload = tool_payload(reply)
    require(payload.get("isError") is not True,
            "finding_row_contains expected a successful tool result")
    findings = payload.get("structuredContent", {}).get("findings")
    require(isinstance(findings, list), "finding_row_contains requires a findings array")
    rows = []
    for finding in findings:
        if isinstance(finding, dict):
            detail = finding.get("detail")
            if isinstance(detail, dict) and isinstance(detail.get("rows"), list):
                rows.extend(detail["rows"])
    def matches(row):
        return isinstance(row, dict) and all(
            key in row and (value in row[key] if isinstance(value, str) and isinstance(row[key], str)
                            else row[key] == value)
            for key, value in expected_row.items())
    require(any(matches(row) for row in rows),
            "findings did not contain the expected row")


def verify_audit(expected, records, verified, optional_prefix=None, session_scn_denial=None):
    require(verified, "audit chain verification failed")
    return verify_audit_records(expected, records, optional_prefix, session_scn_denial)


def verify_audit_records(expected, records, optional_prefix=None, session_scn_denial=None):
    """`session_scn_denial` is the last SCN probe audited before this slice.

    A served session caches its SCN denial, so a later case on the same warm
    session audits unbound count probes without repeating the denial. They are
    accepted only against that earlier record's exact Oracle session and subject.
    A consumed cold-session prefix is the in-slice denial and binds them instead.
    """
    if optional_prefix and records and records[0].get("tool") == optional_prefix["record"]["tool"]:
        require(deep_subset(optional_prefix["record"], records[0]),
                "wrong optional audit prefix record")
        session_scn_denial = records[0]
        records = records[1:]
    require(len(expected) == len(records),
            f"audit record count differs: expected {len(expected)}, observed {len(records)}")
    for item, record in zip(expected, records):
        require(deep_subset(item, record),
                f"wrong ordered audit record for {item.get('tool', 'unknown tool')}")
    if any(item.get("tool") == "impact_probe" for item in expected):
        first = next((record for record in records if record.get("tool") == "impact_probe"), None)
        unbound = first is not None and "observed_scn" not in first
        verify_impact_probe_audit(records, session_scn_denial if unbound else None)
    return records


def verify_impact_probe_audit(records, scn_denial=None):
    """Require a signed, contiguous transcript and identity-bound read-probe pairs.

    The real CLI verifies cryptographic signatures for the whole chain. These
    checks additionally bind this case's exact slice and the probe's certificate.
    """
    digest = re.compile(r"sha256:[0-9a-f]{64}")
    if records and records[0].get("tool") == "scn_capability_probe":
        scn_denial = records[0]
    if scn_denial is not None:
        require(deep_subset({
            "tool": "scn_capability_probe", "danger_level": "READ_ONLY", "decision": "ALLOWED",
            "outcome": "FAILED", "failure": {"error_class": "FLASHBACK_CAPABILITY_UNAVAILABLE",
                                              "ora_code": 904}}, scn_denial),
            "missing audit SCN needs the cold session's documented package denial")
    previous = None
    for record in records:
        require(type(record.get("seq")) is int and record["seq"] > 0
                and all(isinstance(record.get(key), str) and digest.fullmatch(record[key])
                        for key in ("entry_hash", "prev_hash"))
                and isinstance(record.get("signature"), str)
                and re.fullmatch(r"hmac-sha256:[0-9a-f]{64}", record["signature"])
                and isinstance(record.get("key_id"), str) and record["key_id"],
                "impact audit transcript needs signed sequence/hash identities")
        if previous is not None:
            require(record["seq"] == previous["seq"] + 1
                    and record["prev_hash"] == previous["entry_hash"],
                    "impact audit transcript is not one contiguous ordered chain")
        previous = record
    index = 0
    while index < len(records):
        pending = records[index]
        if pending.get("tool") != "impact_probe":
            index += 1
            continue
        require(index + 1 < len(records), "impact probe is missing its terminal audit")
        terminal = records[index + 1]
        require(pending.get("outcome") == "PENDING"
                and terminal.get("tool") == "impact_probe"
                and terminal.get("outcome") == "SUCCEEDED"
                and type(terminal.get("rows_affected")) is int
                and terminal.get("rows_affected") == 1,
                "impact probe requires one pending/succeeded count-row pair")
        for field in ("sql_sha256", "sql_normalized_sha256", "verdict_certificate_core_hash"):
            require(isinstance(pending.get(field), str) and digest.fullmatch(pending[field])
                    and terminal.get(field) == pending[field],
                    f"impact probe pair has different or missing {field}")
        if scn_denial is None:
            require(type(pending.get("observed_scn")) is int and pending["observed_scn"] > 0
                    and terminal.get("observed_scn") == pending["observed_scn"],
                    "impact probe pair lost its observed SCN binding")
            certificate_scn = str(pending["observed_scn"])
        else:
            evidence = scn_denial.get("db_evidence") or {}
            require(evidence.get("sid") and evidence.get("serial_number") and scn_denial.get("subject")
                    and all("observed_scn" not in record and record.get("db_evidence") == evidence
                            and record.get("subject") == scn_denial["subject"]
                            for record in (pending, terminal)),
                    "SCN denial must belong to both unbound count records' Oracle session and subject")
            certificate_scn = None
        for record in (pending, terminal):
            certificate = record.get("verdict_certificate", {})
            require(record.get("danger_level") == "READ_ONLY"
                    and record.get("decision") == "ALLOWED"
                    and certificate.get("level") == "READ_ONLY"
                    and certificate.get("verdict") == "SAFE"
                    and certificate.get("stmt_digest") == record["sql_sha256"]
                    and "observed_scn" in certificate and certificate["observed_scn"] == certificate_scn
                    and certificate.get("bound_audit_hash") == record["entry_hash"],
                    "impact probe certificate does not bind this read-only audit record")
        index += 2


def verify_impact_probe_phase(phase, records, scn_denial=None):
    """Check only the audit entries appended during this RPC."""
    write = phase == "before_write"
    after_denial = phase == "after_scn_denial"
    if after_denial:
        require(records and records[0].get("tool") == "scn_capability_probe",
                "cold preview must first record its SCN capability denial")
    pair = records[1:] if after_denial else records
    require(phase in {"only", "after_scn_denial", "before_write"} and len(pair) == (4 if write else 2)
            and all(record.get("tool") == "impact_probe" for record in pair[:2]),
            f"{phase} RPC needs exactly one leading impact probe pair")
    if write:
        pending, terminal = records[2:]
        require(pending.get("tool") != "impact_probe" and pending.get("tool") == terminal.get("tool")
                and pending.get("outcome") == "PENDING"
                and terminal.get("outcome") in {"SUCCEEDED", "ROLLED_BACK", "HELD_UNCOMMITTED"},
                "write RPC needs the execution audit after its impact probe")
    verify_impact_probe_audit(records, scn_denial)


def impact_probe_audit_selftest():
    """Structural unit transcripts only; native runs verify actual signatures."""
    cases = {case["case_id"]: case for case in load_cases()}
    clone = lambda value: json.loads(json.dumps(value))
    digest = lambda value: "sha256:" + hashlib.sha256(value.encode()).hexdigest()

    def seal(templates):
        records, previous = [], digest("unit previous record")
        denied = templates and templates[0].get("tool") == "scn_capability_probe"
        for index, template in enumerate(templates):
            record = clone(template)
            record.update(seq=index + 10, prev_hash=previous,
                          entry_hash=digest(f"unit record {index}"), key_id="unit-key",
                          signature="hmac-sha256:" + "a" * 64)
            if record.get("tool") == "impact_probe":
                record.update(sql_sha256=digest("unit count SQL"),
                              sql_normalized_sha256=digest("unit normalized count SQL"),
                              observed_scn=7, verdict_certificate_core_hash=digest("unit certificate"))
                record["verdict_certificate"].update(
                    stmt_digest=record["sql_sha256"], observed_scn="7",
                    bound_audit_hash=record["entry_hash"])
            if denied:
                record.update(subject={"stable_id": "unit"}, db_evidence={"sid": "5", "serial_number": "9"})
                if record.get("tool") == "impact_probe":
                    del record["observed_scn"]
                    record["verdict_certificate"]["observed_scn"] = None
            records.append(record)
            previous = record["entry_hash"]
        return records

    def rejected(expected, records, label, verified=True):
        try:
            verify_audit(expected, records, verified)
        except DriverError:
            return
        raise DriverError(f"impact audit verifier accepted planted {label}")

    # Each tuple identifies one RPC's phase and start within the complete case.
    for name, phases in {
        "w4_execute_update_confirmed_commit": [("only", 0), ("before_write", 2)],
        # The diff fixture previews and commits its setup UPDATE between its
        # two SCNs. The final diff contributes no records to this slice.
        "w4_diff_as_of_scn_detects_change": [("only", 0), ("before_write", 2)],
        # Rollback-by-default executes directly and collects its COUNT once.
        "w4_execute_update_rollback_default": [("before_write", 0)],
        "w4_execute_delete_multi_row_rollback": [("before_write", 0)],
        # A cold owner records its missing audit-SCN grant before the preview COUNT.
        "w4_runtime_issue49_commit_race_not_reported_cancelled": [("after_scn_denial", 0), ("before_write", 3)],
        "w4_execute_token_replay_refused": [("only", 0), ("before_write", 2)],
        "w4_backstop_elevated_write_succeeds": [("only", 2), ("before_write", 4)],
        "w4_preview_dml_row_estimate_matches_reread": [("before_write", 0)],
        "w4_checkpoint_then_undo_to_restores_rows": [("only", 2), ("before_write", 4)],
    }.items():
        expected = cases[name]["audit_expect"]
        marked = [call["impact_probe_audit"] for call in [*cases[name].get("steps", []), cases[name]["call"]]
                  if "impact_probe_audit" in call]
        require(marked == [phase for phase, _ in phases]
                and sum(item.get("tool") == "impact_probe" for item in expected) == 2 * len(phases),
                f"{name} must require the guarded count for each declared RPC")
        records = seal(expected)
        verify_audit(expected, records, True)
        for phase, start in phases:
            end = start + {"only": 2, "after_scn_denial": 3, "before_write": 4}[phase]
            denial = records[0] if start and phases[0][0] == "after_scn_denial" else None
            verify_impact_probe_phase(phase, records[start:end], denial)
            # The overall audit can be identical even when both counts ran in
            # preview and the apply RPC never re-read. Check each RPC boundary.
            for misplaced in (seal(expected[start + 2:end]),
                              seal(expected[start:start + 2] + expected[start:end])):
                try:
                    verify_impact_probe_phase(phase, misplaced, denial)
                except DriverError:
                    continue
                raise DriverError(f"{name} accepted a missing or duplicate RPC count")
        # Keep the other structural invariants valid: count checks must catch
        # a missing/extra signed record even if its remaining chain is linked.
        for index in range(len(records)):
            rejected(expected, seal(expected[:index] + expected[index + 1:]), "missing record")
        rejected(expected, seal(expected + [expected[-1]]), "extra linked record")
        probe = next(i for i, item in enumerate(expected) if item["tool"] == "impact_probe")
        for label, index, field, value in (
                ("wrong probe kind", probe, "danger_level", "GUARDED"),
                ("wrong terminal kind", probe + 1, "tool", "oracle_execute"),
                ("sequence gap", probe + 1, "seq", records[probe + 1]["seq"] + 1),
                ("boolean sequence", probe, "seq", True),
                ("broken predecessor", probe + 1, "prev_hash", digest("wrong predecessor")),
                ("different SQL", probe + 1, "sql_sha256", digest("wrong SQL")),
                ("different SCN", probe + 1, "observed_scn", 8),
                ("unsigned record", probe, "signature", "")):
            changed = clone(records)
            changed[index][field] = value
            rejected(expected, changed, label)
        changed = clone(records)
        changed[probe], changed[probe + 1] = changed[probe + 1], changed[probe]
        rejected(expected, changed, "wrong probe order")
        changed = clone(records)
        changed[probe]["verdict_certificate"]["bound_audit_hash"] = digest("different audit record")
        rejected(expected, changed, "unbound certificate")
        changed = clone(records)
        changed[probe + 1]["observed_scn"] = 8
        changed[probe + 1]["verdict_certificate"]["observed_scn"] = "8"
        rejected(expected, changed, "different pair SCN with consistent terminal certificate")
        rejected(expected, records, "unverified chain", verified=False)
    # A warm session audited its SCN denial in an earlier case; this slice's
    # unbound count pair is valid only against that same session and subject.
    certificate = {"level": "READ_ONLY", "verdict": "SAFE"}
    cold = seal([{"tool": "scn_capability_probe", "danger_level": "READ_ONLY", "decision": "ALLOWED",
                  "outcome": "FAILED", "failure": {"error_class": "FLASHBACK_CAPABILITY_UNAVAILABLE",
                                                   "ora_code": 904}},
                 {"tool": "impact_probe", "danger_level": "READ_ONLY", "decision": "ALLOWED",
                  "outcome": "PENDING", "verdict_certificate": dict(certificate)},
                 {"tool": "impact_probe", "danger_level": "READ_ONLY", "decision": "ALLOWED",
                  "outcome": "SUCCEEDED", "rows_affected": 1, "verdict_certificate": dict(certificate)}])
    denial, warm = cold[0], cold[1:]
    expected = [{key: value for key, value in record.items() if key in ("tool", "decision", "outcome")}
                for record in warm]
    verify_audit(expected, warm, True, session_scn_denial=denial)
    rejected(expected, warm, "unbound warm-session probes without the earlier denial")
    for label, change in (
            ("earlier denial from another Oracle session",
             lambda record: record.update(db_evidence={"sid": "6", "serial_number": "9"})),
            ("earlier denial from another subject", lambda record: record.update(subject={"stable_id": "other"})),
            ("earlier SCN probe that succeeded", lambda record: record.update(outcome="SUCCEEDED"))):
        other = clone(denial)
        change(other)
        try:
            verify_audit(expected, warm, True, session_scn_denial=other)
        except DriverError:
            continue
        raise DriverError(f"impact audit verifier accepted {label}")
    # The same exact expectation holds cold (declared prefix consumed and bound
    # in-slice) and warm (bound to the session's earlier denial).
    prefix = {"record": {"tool": "scn_capability_probe", "decision": "ALLOWED", "outcome": "FAILED",
                         "failure": {"error_class": "FLASHBACK_CAPABILITY_UNAVAILABLE"}},
              "max_count": 1, "reason": "unit cold session"}
    verify_audit(expected, cold, True, prefix)
    verify_audit(expected, warm, True, prefix, session_scn_denial=denial)
    rejected(expected, cold, "cold denial without the declared prefix")
    for label, records, earlier in (
            ("warm probes without any denial", warm, None),
            ("cold prefix from another Oracle session",
             [{**cold[0], "db_evidence": {"sid": "6", "serial_number": "9"}}, *warm], None),
            ("cold prefix without its ORA-00904 evidence",
             [{**cold[0], "failure": {"error_class": "FLASHBACK_CAPABILITY_UNAVAILABLE"}}, *warm], None)):
        try:
            verify_audit(expected, records, True, prefix, session_scn_denial=earlier)
        except DriverError:
            continue
        raise DriverError(f"impact audit verifier accepted {label}")
    print(compact({"selftest": "impact_probe_exact_kind_order_chain_and_count", "verdict": "pass"}))


def view_commitment(domain, value):
    return "sha256:" + hashlib.sha256(domain.encode() + b"\0" + value).hexdigest()


def verify_view_proof_audit(connection, targets, records):
    """Compare signed commitments with the actual fixture's catalog source/identity."""
    require(len(records) == 2, "view proof needs pending and terminal read audit")
    proofs = records[0].get("db_evidence", {}).get("view_proofs", [])
    require(proofs and proofs == records[1].get("db_evidence", {}).get("view_proofs"),
            "view proof missing or different between pending and terminal audit")
    require(all(record.get("schema_version", 0) >= 13 for record in records),
            "view commitments require a schema that authenticates them")
    for proof in proofs:
        require(set(proof) == {"identity_hash", "source_hash", "dependency_hash", "basis"}
                and proof["basis"] in {"trusted_source", "object_oracle_maintained",
                                      "owner_oracle_maintained", "proven_relation"}
                and all(re.fullmatch(r"sha256:[0-9a-f]{64}", proof[field] or "")
                        for field in ("identity_hash", "dependency_hash")),
                "malformed or unlabeled view proof commitment")
    for target in targets:
        owner, name = target.split(".", 1)
        name = name.strip('"')
        with connection.cursor() as cursor:
            cursor.execute("SELECT object_id, edition_name FROM all_objects "
                           "WHERE owner=:1 AND object_name=:2 AND object_type='VIEW'",
                           [owner, name])
            identities = cursor.fetchall()
            require(len(identities) == 1, "view fixture must have one exact catalog identity")
            object_id, edition = identities[0]
            identity = json.dumps([owner, name, "VIEW", object_id, edition],
                                  separators=(",", ":"), ensure_ascii=False).encode()
            identity_hash = view_commitment("oraclemcp:view-identity:v1", identity)
            matches = [proof for proof in proofs if proof["identity_hash"] == identity_hash]
            require(len(matches) == 1, "signed view proof lacks the exact catalog identity")
            proof = matches[0]
            if owner == "SYS":
                require(proof["basis"] == "object_oracle_maintained"
                        and proof["source_hash"] is None,
                        "dictionary proof must name its real maintenance evidence basis")
            else:
                cursor.execute("SELECT text_vc, text_length FROM all_views "
                               "WHERE owner=:1 AND view_name=:2", [owner, name])
                source, length = cursor.fetchone()
                require(source is not None and len(source) == length,
                        "fixture source is unavailable or truncated")
                require(proof["basis"] == "trusted_source"
                        and proof["source_hash"] == "sha256:" + hashlib.sha256(source.encode()).hexdigest(),
                        "signed source hash differs from the actual complete view definition")
            require(proof["dependency_hash"] != view_commitment(
                        "oraclemcp:view-dependencies:v1", b"[]"),
                    "fixture view needs a nonempty dependency commitment")
    return {"nodes": len(proofs), "catalog_targets": len(targets), "signed": True}


def verify_level_expiry_audit(case, reply, records, verified):
    verify_audit(case["audit_expect"], records, verified)
    require(len(records) == 2, "TTL expiry needs exactly one elevation and one refusal audit")
    refusal = records[1]
    expected_hash = "sha256:" + hashlib.sha256(case["call"]["arguments"]["sql"].encode()).hexdigest()
    require(refusal.get("sql_sha256") == expected_hash
            and isinstance(refusal.get("signature"), str) and refusal["signature"]
            and isinstance(refusal.get("key_id"), str) and refusal["key_id"],
            "TTL refusal audit lacks its signed caller-SQL binding")
    require(tool_payload(reply).get("structuredContent", {}).get("statement_outcome") == "not_started",
            "TTL refusal must prove its statement was not started")
    return {"records": len(records), "refusal_sql_sha256": expected_hash,
            "signed": True, "statement_outcome": "not_started"}


def verify_coverage(tools, cases, report_path=None):
    report = coverage_status(tools, cases)
    if report_path is not None:
        report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    require(not report["missing_positive"],
            f"tools without a positive case: {', '.join(report['missing_positive'])}")
    return report


def declared_capabilities(lane):
    facts = {f"version:{lane['version']}", f"edition:{lane['edition']}"}
    facts.update("feature:" + feature for feature in lane["features"])
    facts.update("priv:" + privilege for privilege in lane["privileges"])
    facts.update("licence:" + licence for licence in lane["licences"])
    if lane["adb"]:
        facts.add("adb")
    return facts


def coverage_status(tools, cases):
    matrix = json.loads(CAPABILITIES.read_text())
    declared = [declared_capabilities(lane) for lane in matrix["lanes"].values()]
    positives = set()
    for case in cases:
        if (not case["case_id"].startswith(("w4_", "rel012_"))
                or not any(set(case["requires"]) <= facts for facts in declared)):
            continue
        for call in [case, *case.get("steps", [])]:
            if ("tool" in call
                    and not ({"error_class", "error_classes"} & call["expect"].keys())
                    and "error_class" not in call["expect"].get("json_subset", {})):
                positives.add(call["tool"])
    canonical = {name for name, metadata in tools.items() if not metadata.get("alias_of")}
    missing = sorted(canonical - positives)
    return {"registered": len(tools), "canonical": len(canonical),
            "positive_covered": len(canonical & positives),
            "missing_positive": missing}


def validate_case(case, filename):
    require(isinstance(case, dict), f"{filename}: case must be an object")
    require(CASE_FIELDS <= case.keys() and case.keys() <= CASE_FIELDS | OPTIONAL_CASE_FIELDS,
            f"{filename}: case fields mismatch: {sorted(case.keys() ^ CASE_FIELDS)}")
    require(re.fullmatch(r"(?:w4|rel012)_[a-z0-9_]+", case["case_id"]), "invalid case_id")
    require(isinstance(case["tool"], str) and case["tool"], "missing tool name")
    if "test_id" in case:
        manifest = json.loads(RELEASE_MANIFEST.read_text())
        declared = next((item for item in manifest if item["test_id"] == case["test_id"]), None)
        require(declared is not None and declared["reproducible"] == "live"
                and declared["tool_or_path"] == case["tool"],
                "test_id must declare a live release scenario for this exact tool")
    require(case["level"] in {"READ_ONLY", "READ_WRITE", "DDL", "ADMIN"}, "invalid level")
    if "conditional_ddl" in case:
        fixture = case["conditional_ddl"]
        require(isinstance(fixture, dict) and set(fixture) == {"scenario", "owner", "name", "object_type"}
                and fixture["scenario"] in {"create_twice", "create_index", "drop_absent", "drop_present", "pre23_refusal"}
                and fixture["owner"] == "${owner}" and isinstance(fixture["name"], str)
                and fixture["object_type"] in {"TABLE", "INDEX"} and case["level"] == "DDL"
                and case["tool"] == ("oracle_preview_sql" if fixture["scenario"] == "pre23_refusal" else "oracle_execute"),
                "conditional DDL needs its run-owned target, scenario, tool and level")
    require(case.get("profile_variant", "masked") in PROFILE_VARIANTS,
            f"profile_variant must be one of {sorted(PROFILE_VARIANTS)}")
    if "view_proof_audit" in case:
        require(isinstance(case["view_proof_audit"], list) and case["view_proof_audit"]
                and all(isinstance(target, str) and "." in target for target in case["view_proof_audit"]),
                "view_proof_audit needs exact qualified fixture views")
    if case.get("profile_variant") in {"synthetic_raw", "synthetic_owner", "synthetic_owner_short"}:
        require(case["level"] == "READ_ONLY" and case.get("setup_phase") == "before_server",
                "synthetic fixture profiles require precreated READ_ONLY fixtures")
    if case["case_id"] == DEPENDENCY_TIMEOUT_CASE:
        require(case.get("profile_variant", "masked") == "masked" and case["level"] == "DDL"
                and case["tool"] == "oracle_preview_sql" and case["call"]["arguments"].get("timeout_seconds") == 30,
                "the dependency timeout needs the existing DDL lane with a separate 30-second request budget")
    if "runtime_timeout_probe" in case:
        require(case["runtime_timeout_probe"] is True
                and case["case_id"] == "w4_runtime_issue48_timeout_zero_refused_and_long_read_cut_at_2s"
                and case["tool"] == "oracle_query"
                and case.get("profile_variant") == "synthetic_owner_short"
                and case["expect"] == {"error_class": "TIMEOUT"},
                "runtime timeout probe needs its exact two-second owner query case")
    if "runtime_preview_rate_probe" in case:
        require(case["runtime_preview_rate_probe"] is True
                and case["case_id"] == "w4_impact_rate_limit_holds"
                and case["tool"] == "oracle_set_session_level"
                and case["level"] == "READ_ONLY"
                and case["call"] == {"arguments": {"level": "READ_WRITE", "ttl_seconds": 60}}
                and case["expect"] == {"error_class": "RATE_LIMITED"},
                "preview rate probe needs its default 30-preview burst case")
    if case.get("profile_variant") == "synthetic_owner_rw":
        require(case["level"] == "READ_WRITE",
                "synthetic owner write profile is restricted to explicit READ_WRITE cases")
    if case.get("profile_variant") == "synthetic_owner_policy":
        require(case["level"] == "READ_WRITE" and case["case_id"] in POLICY_GRANT_CASES,
                "the run-owned sql_policy profile is restricted to its declared W13 policy cases")
    if case.get("profile_variant") == "synthetic_owner_compile":
        require(case["level"] == "DDL" and case["tool"] == "oracle_compile_object"
                and case["case_id"] in {
                    "w4_compile_object_same_owner_view_with_error_lists_errors",
                    "w4_compile_object_same_owner_trigger_with_error_lists_errors",
                    "w4_compile_object_cross_owner_synonym_absence_refused"},
                "same-owner compile identity is restricted to its explicit DDL diagnostics cases")
    if case.get("profile_variant") in {"synthetic_cross_rw", "synthetic_cross_rw_no_dictionary", "synthetic_cross_rw_strict"}:
        require(case["level"] == "READ_WRITE",
                "cross-schema write profiles are restricted to explicit READ_WRITE cases")
    if case.get("profile_variant") in {"synthetic_cross_security", "synthetic_cross_security_strict"}:
        require(case["level"] == "READ_ONLY",
                "security evidence profiles are pinned to READ_ONLY")
    require("plan_contains" not in case
            or (isinstance(case["plan_contains"], str) and case["plan_contains"]),
            "plan_contains must be a nonempty string")
    require("row_contains" not in case
            or (isinstance(case["row_contains"], dict) and case["row_contains"]
                and all(isinstance(key, str) and key for key in case["row_contains"])),
            "row_contains must be a nonempty object with nonempty string keys")
    require("finding_row_contains" not in case
            or (isinstance(case["finding_row_contains"], dict) and case["finding_row_contains"]
                and all(isinstance(key, str) and key
                        for key in case["finding_row_contains"])),
            "finding_row_contains must be a nonempty object with nonempty string keys")
    if case.get("profile_variant") == "protected":
        require(case["level"] == "READ_ONLY", "a protected profile is pinned at READ_ONLY")
    if case.get("profile_variant") == "capped_rw":
        require(case["level"] in {"READ_ONLY", "READ_WRITE"},
                "the capped_rw profile's ceiling is READ_WRITE")
    if case.get("profile_variant") == "short_admin":
        require(case["level"] == "ADMIN",
                "short_admin is reserved for deadline-accounted lane cases")
    if "runtime_retention_probe" in case:
        require(case["runtime_retention_probe"] is True
                and case["case_id"] == "w4_diff_retention_exceeded_typed"
                and case["tool"] == "oracle_diff" and case["level"] == "READ_ONLY",
                "runtime retention probing is reserved for the oracle_diff retention case")
    if "runtime_awr_probe" in case:
        require(case["runtime_awr_probe"] is True
                and case["case_id"] == "w4_diagnostics_licensed_profile_serves_awr"
                and case["tool"] == "oracle_plan_timeline"
                and case.get("profile_variant") == "synthetic_licensed"
                and case["level"] == "READ_ONLY",
                "runtime AWR probing is reserved for the positive licensed AWR case")
    if "environment_skips" in case:
        require((case.get("runtime_retention_probe") is True
                 and case["environment_skips"] == RETENTION_SKIP_CODES)
                or (case.get("runtime_awr_probe") is True
                    and case["environment_skips"] == AWR_SKIP_CODES),
                "environment skip must name the exact declared retention or AWR limitation")
    if "flashback_grant_owner" in case or case["case_id"] in FLASHBACK_OWNER_PROFILES:
        require(case.get("flashback_grant_owner") is True and case["case_id"] in FLASHBACK_OWNER_PROFILES
                and case.get("profile_variant") == FLASHBACK_OWNER_PROFILES[case["case_id"]],
                "flashback grant requires an explicit positive SCN case and its disposable owner")
    if "audit_optional_prefix" in case:
        prefix = case["audit_optional_prefix"]
        prefix_consumer = (case["case_id"] == "w4_runtime_issue47_killed_session_dml_not_replayed"
                           and "kill_served_session_dml_user" in case["call"])
        prefix_consumer = prefix_consumer or (
            case["case_id"] in {"w4_query_issue35_user_objects", "w4_query_issue35_user_tab_columns",
                                "w4_query_issue35_user_sequences"}
            and case.get("profile_variant") == "synthetic_owner"
            and case["tool"] == "oracle_query" and case.get("view_proof_audit"))
        # W13 grant previews and uses count rows on the run-owned owner session;
        # its first count audits the session's SCN denial only when it is cold.
        prefix_consumer = prefix_consumer or (
            (case["case_id"].startswith("w4_request_grant_")
             or case["case_id"] == "w4_execute_read_only_visible_without_grant_refused")
            and case.get("profile_variant") in {"synthetic_owner_rw", "synthetic_owner_policy"}
            and any(item.get("tool") == "impact_probe" for item in case["audit_expect"]))
        require(prefix_consumer
                and isinstance(prefix, dict) and set(prefix) == {"record", "max_count", "reason"}
                and type(prefix["max_count"]) is int and prefix["max_count"] == 1
                and isinstance(prefix["reason"], str) and prefix["reason"].strip()
                and prefix["record"] == {"tool": "scn_capability_probe", "decision": "ALLOWED",
                                         "outcome": "FAILED", "failure": {
                                             "error_class": "FLASHBACK_CAPABILITY_UNAVAILABLE"}},
                "this declared cold-session case allows only one exact degraded SCN prefix")
    if "steps" in case:
        validate_steps(case)
    require(isinstance(case["transports"], list) and case["transports"]
            and set(case["transports"]) <= {"stdio", "http"}
            and len(case["transports"]) == len(set(case["transports"])), "invalid transports")
    require(isinstance(case["requires"], list) and all(isinstance(x, str) for x in case["requires"]),
            "invalid requires")
    require(len(case["requires"]) == len(set(case["requires"])), "duplicate capability requirement")
    if "expect_by_version" in case:
        by_version = case["expect_by_version"]
        require(isinstance(by_version, dict) and set(by_version) == {"23", "pre23"},
                "expect_by_version must define both 23 and pre23 projections")
        for expectation in by_version.values():
            verify_expect_shape(expectation)
    require(isinstance(case["setup"], list), "setup must be an array")
    require(case.get("setup_phase", "before_call") in {"before_call", "before_server"},
            "setup_phase must be before_call or before_server")
    require("audit_zero_executions" not in case or type(case["audit_zero_executions"]) is bool,
            "audit_zero_executions must be boolean")
    if "setup_ready_sql" in case:
        require(isinstance(case["setup_ready_sql"], str)
                and case["setup_ready_sql"].lstrip().upper().startswith("SELECT "),
                "setup_ready_sql needs a SELECT")
    # A before_server setup exists for the whole lane run (and for every shard, since
    # the lane applies them all before the server starts), so other cases' catalog
    # reads (orient, search, describe) would see it. W13 grant fixtures live only
    # for their own case: created just before it, dropped by its cleanup.
    if case["case_id"].startswith("w4_request_grant_") or case["case_id"] in W13_GRANT_CASES:
        require(case.get("setup_phase", "before_call") == "before_call",
                "W13 grant fixtures must be created before_call so no other case sees them")
    for action in case["setup"]:
        require(isinstance(action, dict) and set(action) == {"sql"}
                and isinstance(action["sql"], str) and action["sql"],
                "setup action needs exact nonempty sql field")
    require(isinstance(case["call"], dict) and isinstance(case["call"].get("arguments"), dict),
            "call.arguments must be an object")
    require(set(case["call"]) <= {"arguments", "raw_arguments", "retry", "retry_expect", "repeat_count", "repeat_expect", "parallel", "mutation", "baseline_arguments", "contract_baseline", "vsql_absent_marker", "cancel_marker", "cancel_barrier", "progress_token", "reuse_after_cancel", "cancel_audit", "lock_sql", "cancel_mutation_audit", "cancel_after_completion", "kill_served_session_user", "kill_served_session_dml_user", "scn_cache_expect", "session_busy", "queued_read", "generated_sampler_absent", "impact_probe_audit", "zero_db_roundtrips", "oauth_scope"},
            "unknown call field")
    if "oauth_scope" in case["call"]:
        validate_oauth_scope(case, case["call"]["oauth_scope"])
    for call in [case["call"], *case.get("steps", [])]:
        if "impact_probe_audit" in call:
            require(call["impact_probe_audit"] in ("only", "after_scn_denial", "before_write"),
                    "unknown impact probe audit phase")
    if "zero_db_roundtrips" in case["call"]:
        require(case["call"]["zero_db_roundtrips"] is True and case["level"] == "DDL"
                and case["tool"] == "oracle_create_or_replace"
                and case["call"]["arguments"].get("execute") is True
                and "confirm" not in case["call"]["arguments"],
                "round-trip check requires a grantless source apply")
    if "name_alias_matrix" in case:
        require(case["name_alias_matrix"] is True
                and case["case_id"] == "rel012_i40_common_name_matrix",
                "name alias matrix belongs to its declared release case")
    if "mask_certificate_audit" in case:
        require(case["mask_certificate_audit"] is True
                and case["test_id"] == "w4_sample_rows_sample_mask"
                and case["tool"] == "oracle_sample_rows",
                "mask certificate check belongs to the declared sampler scenario")
    if "catalog_rows_positive" in case:
        require(case["catalog_rows_positive"] is True
                and case["tool"] in {"oracle_plsql_live_snapshot", "oracle_plsql_blast_radius"},
                "positive catalog row proof belongs to the live engine tools")
    if "generated_sampler_absent" in case["call"]:
        require(case["call"]["generated_sampler_absent"] is True
                and case["case_id"] in {"rel012_i53_sample_policy", "rel012_i53_sample_view"}
                and case["tool"] == "oracle_sample_rows"
                and "priv:SELECT_V_SQL" in case["requires"],
                "generated sampler absence requires a declared refusal and V$SQL")
    if "queued_read" in case["call"]:
        queued = case["call"]["queued_read"]
        require(case["case_id"] == "rel012_i50_queued_budget"
                and case["tool"] == "oracle_query" and case["level"] == "READ_WRITE"
                and set(queued) == {"hold_marker", "arguments", "expired_marker"}
                and queued["arguments"].get("timeout_seconds") == 1
                and queued["hold_marker"] in case["call"]["arguments"]["sql"]
                and queued["expired_marker"] in queued["arguments"]["sql"]
                and "priv:SELECT_V_SQL" in case["requires"],
                "queued-read proof requires its two marked real reads and one-second budget")
    if "session_busy" in case["call"]:
        busy = case["call"]["session_busy"]
        require(case["case_id"] == "w4_runtime_issue50_session_busy"
                and case["transports"] == ["stdio", "http"]
                and case.get("profile_variant", "masked") == "masked"
                and isinstance(busy, dict)
                and set(busy) == {"marker", "lock_sql", "queued_arguments", "retry_arguments"}
                and all(isinstance(busy[key], str) and busy[key]
                        for key in ("marker", "lock_sql"))
                and all(isinstance(busy[key], dict)
                        for key in ("queued_arguments", "retry_arguments")),
                "issue50 session-busy case needs both transports and a row-lock barrier")
    if "contract_baseline" in case["call"]:
        require(isinstance(case["call"]["contract_baseline"], dict)
                and case["level"] == "READ_ONLY" and not case["call"].get("mutation")
                and not case["setup"],
                "contract_baseline needs a READ_ONLY case without mutation or setup")
    if "vsql_absent_marker" in case["call"]:
        require(isinstance(case["call"]["vsql_absent_marker"], str)
                and re.fullmatch(r"W4MARK_[A-Z0-9]{12,32}", case["call"]["vsql_absent_marker"]),
                "vsql_absent_marker needs a unique synthetic marker")
        require(("error_class" in case["expect"]
                 or "error_class" in case["expect"].get("json_subset", {}))
                and "priv:SELECT_V_SQL" in case["requires"],
                "V$SQL absence is only valid for a refusal case on a probed capable lane")
    if "cancel_marker" in case["call"]:
        require(isinstance(case["call"]["cancel_marker"], str)
                and re.fullmatch(r"W4MARK_[A-Z0-9]{12,32}", case["call"]["cancel_marker"])
                and "priv:SELECT_V_SQL" in case["requires"],
                "cancel_marker needs a unique synthetic marker and V$SQL capability")
        require("parallel" not in case["call"] and "raw_arguments" not in case["call"],
                "cancel case cannot use parallel or raw arguments")
        require(case["call"]["cancel_marker"] in compact(case["call"]["arguments"]),
                "cancel marker must appear in the tool arguments")
    if "cancel_barrier" in case["call"]:
        require("cancel_marker" in case["call"]
                and isinstance(case["call"]["cancel_barrier"], str)
                and case["call"]["cancel_barrier"],
                "cancel_barrier needs a marked cancellation call and a nonempty DBMS_PIPE name")
    if "progress_token" in case["call"]:
        require("cancel_marker" in case["call"]
                and isinstance(case["call"]["progress_token"], str)
                and case["call"]["progress_token"],
                "progress_token needs a marked cancellation call and a nonempty token")
    if "reuse_after_cancel" in case["call"]:
        require(case["call"]["reuse_after_cancel"] is True and "cancel_marker" in case["call"],
                "reuse_after_cancel is only meaningful after a marked cancellation")
    if "cancel_audit" in case["call"]:
        require(case["call"]["cancel_audit"] is True and "cancel_marker" in case["call"],
                "cancel_audit is only meaningful after a marked cancellation")
    if "lock_sql" in case["call"]:
        require("cancel_marker" in case["call"]
                and isinstance(case["call"]["lock_sql"], str)
                and case["call"]["lock_sql"].strip(),
                "lock_sql is only meaningful for a marked cancellation call")
    if "cancel_mutation_audit" in case["call"]:
        require(case["call"]["cancel_mutation_audit"] is True
                and case["call"].get("mutation") is True
                and "cancel_marker" in case["call"],
                "cancel_mutation_audit needs a marked mutation")
    if "cancel_after_completion" in case["call"]:
        require(case["call"]["cancel_after_completion"] is True
                and case["call"].get("mutation") is True
                and case["call"]["arguments"].get("commit") is True,
                "cancel_after_completion needs a committed mutation")
    if "kill_served_session_user" in case["call"]:
        user = case["call"]["kill_served_session_user"]
        require(isinstance(user, str) and (user == "${owner}" or re.fullmatch(r"W4O_W4[0-9]{4}[A-F0-9]{6}", user)),
                "kill_served_session_user must be the exact run-owned owner")
        require(case["tool"] == "oracle_query" and case["transports"] == ["stdio", "http"]
                and case["level"] == "READ_ONLY" and not case["call"].get("mutation"),
                "killed-session recovery covers both read-only oracle_query transports")
    if "kill_served_session_dml_user" in case["call"]:
        user = case["call"]["kill_served_session_dml_user"]
        require(isinstance(user, str) and (user == "${owner}" or re.fullmatch(r"W4O_W4[0-9]{4}[A-F0-9]{6}", user)),
                "kill_served_session_dml_user must be the exact run-owned owner")
        require(case["tool"] == "oracle_execute" and case["transports"] == ["stdio"]
                and case["level"] == "READ_WRITE" and case["call"].get("mutation"),
                "killed-session DML is a mutating stdio oracle_execute case")
    require("retry" not in case["call"] or type(case["call"]["retry"]) is bool,
            "call.retry must be boolean")
    require("mutation" not in case["call"] or type(case["call"]["mutation"]) is bool,
            "call.mutation must be boolean")
    require("raw_arguments" not in case["call"] or isinstance(case["call"]["raw_arguments"], str),
            "call.raw_arguments must be a JSON string")
    require("baseline_arguments" not in case["call"] or
            (case["case_id"].startswith("w4_contract_") and
             isinstance(case["call"]["baseline_arguments"], dict)),
            "baseline_arguments is reserved for generated contract cases")
    if "retry_expect" in case["call"]:
        require(case["call"].get("retry") is True, "retry_expect requires retry")
        verify_expect_shape(case["call"]["retry_expect"])
    if "repeat_count" in case["call"]:
        require(type(case["call"]["repeat_count"]) is int and 2 <= case["call"]["repeat_count"] <= 20,
                "repeat_count must be a bounded integer in 2..20")
        if "repeat_expect" in case["call"]:
                verify_expect_shape(case["call"]["repeat_expect"])
    if "scn_cache_expect" in case["call"]:
        require(case["call"]["scn_cache_expect"] is True
                and case["case_id"] == "w4_runtime_issue46_scn_probe_cached"
                and case["call"].get("repeat_count") == 20,
                "SCN cache expectation is reserved for the 20-read issue46 case")
    if "parallel" in case["call"]:
        workers = case["call"]["parallel"]
        require(isinstance(workers, list) and 2 <= len(workers) <= 8,
                "parallel call requires 2..8 workers")
        require(case["transports"] == ["http"]
                or (case["case_id"] == "w4_impact_cost_interleaved_ids"
                    and case["tool"] == "oracle_explain_plan" and case["transports"] == ["stdio", "http"]),
                "parallel calls require separate client sessions")
        require(all(isinstance(worker, dict)
                    and set(worker) in ({"arguments", "expect"},
                                       {"arguments", "expect", "plan_contains"})
                    and isinstance(worker["arguments"], dict) for worker in workers),
                "parallel worker needs arguments and expect")
        for worker in workers:
            verify_expect_shape(worker["expect"])
            require("plan_contains" not in worker
                    or (isinstance(worker["plan_contains"], str) and worker["plan_contains"]),
                    "parallel plan_contains must be a nonempty string")
        require("json_subset" in case["expect"], "parallel aggregate expects json_subset")
    require(isinstance(case["db_reread"], list) and isinstance(case["audit_expect"], list),
            "db_reread/audit_expect must be arrays")
    require(isinstance(case.get("cleanup_reread", []), list),
            "cleanup_reread must be an array")
    for reread in case["db_reread"] + case.get("cleanup_reread", []):
        require(isinstance(reread, dict) and set(reread) == {"sql", "rows"}
                and isinstance(reread["sql"], str) and isinstance(reread["rows"], list),
                "db_reread needs SQL and exact rows")
    for item in case["audit_expect"]:
        require(isinstance(item, dict) and {"tool", "decision", "outcome"} <= item.keys()
                and all(isinstance(item[key], str) for key in ("tool", "decision", "outcome")),
                "audit_expect needs tool, decision, outcome")
    require("cleanup" not in case or isinstance(case["cleanup"], list),
            "cleanup must be an array of run-owned DDL actions")
    for action in case.get("cleanup", []):
        require(isinstance(action, dict) and set(action) == {"sql"}
                and isinstance(action["sql"], str) and action["sql"],
                "cleanup action needs exact nonempty SQL")
    if case["call"].get("mutation"):
        step_audits = any("audit_record" in step or "audit_records" in step
                          for step in case.get("steps", []))
        require(case["db_reread"] and (case["audit_expect"] or step_audits
                                         or case["call"].get("cancel_mutation_audit")),
                "mutating case needs independent DB re-read and audit expectations")
    require(isinstance(case["on_unsupported"], dict)
            and isinstance(case["on_unsupported"].get("error_class"), str),
            "on_unsupported needs exact error_class")
    verify_expect_shape(case["expect"])
    verify_expect_shape(case["on_unsupported"])
    return case


def validate_steps(case):
    """Steps run in order on the case's own session before its `call`.

    A step is exactly one of: a tool call {tool, arguments, expect, capture?};
    {wait_level, deadline_seconds} which polls the session status until the
    level is reached (an event barrier with a deadline, never a bare sleep);
    or {audit_report: {contains: [...]}} which renders this run's audit file;
    or {audit_record: {tool, ...}} / {audit_records: [...]} which checks exact readable audit fields;
    or {db_reread: [...]} which observes state through the independent Oracle connection.
    """
    steps = case["steps"]
    require(isinstance(steps, list) and 1 <= len(steps) <= 8, "steps needs 1..8 entries")
    require(not ({"parallel", "cancel_marker", "retry", "raw_arguments", "baseline_arguments"}
                 & case["call"].keys()),
            "steps cannot be combined with parallel, cancel, retry or raw calls")
    require(case.get("profile_variant", "masked") not in {"synthetic_raw", "synthetic_owner"}
            or (case["case_id"] in {"rel012_i35_dictionary_view", "rel012_i40_common_name_matrix",
                                   "w4_sample_rows_bounded_max_rows"}
                and case["level"] == "READ_ONLY"
                and all(step.get("tool") in {"oracle_query", "oracle_describe", "oracle_describe_view", "oracle_describe_index", "oracle_describe_trigger", "oracle_get_ddl", "oracle_get_source", "oracle_sample_rows"} for step in steps)),
            "steps need a writable lab profile")
    require(not case["requires"],
            "steps cases run on every lane; an unsupported lane would skip the steps unasserted")
    known = set()
    for index, step in enumerate(steps):
        require(isinstance(step, dict), "step must be an object")
        if "tool" in step:
            require(set(step) <= {"tool", "arguments", "expect", "capture", "impact_probe_audit", "oauth_scope"}
                    and {"tool", "arguments", "expect"} <= step.keys(),
                    "tool step needs tool, arguments, expect and optional capture")
            if "oauth_scope" in step:
                validate_oauth_scope(case, step["oauth_scope"])
            require(isinstance(step["tool"], str) and step["tool"]
                    and isinstance(step["arguments"], dict), "tool step needs a name and arguments")
            verify_expect_shape(step["expect"])
            for name in CAPTURE.findall(compact(step["arguments"])):
                require(name in known, f"step uses capture {name} before it is recorded")
            capture = step.get("capture", {})
            require(isinstance(capture, dict)
                    and all(re.fullmatch(r"[a-z][a-z0-9_]{0,31}", name) and isinstance(pointer, str)
                            and pointer.startswith("/") for name, pointer in capture.items()),
                    "capture maps names to JSON pointers into structuredContent")
            known |= set(capture)
            if step["tool"] in {"oracle_execute", "oracle_undo_to"}:
                require(index + 1 < len(steps)
                        and isinstance(steps[index + 1], dict)
                        and set(steps[index + 1]) == {"db_reread"},
                        "a mutating tool step needs an immediate independent db_reread step")
        elif "db_reread" in step:
            reads = step["db_reread"]
            require(set(step) == {"db_reread"} and isinstance(reads, list)
                    and 1 <= len(reads) <= 8
                    and all(isinstance(read, dict) and set(read) == {"sql", "rows"}
                            and isinstance(read["sql"], str)
                            and read["sql"].lstrip().upper().startswith(("SELECT ", "WITH "))
                            and isinstance(read["rows"], list) for read in reads),
                    "db_reread step needs 1..8 exact SELECT/WITH row expectations")
        elif "external_scn_capture" in step:
            require(set(step) == {"external_scn_capture"}
                    and isinstance(step["external_scn_capture"], str)
                    and re.fullmatch(r"[a-z][a-z0-9_]{0,31}", step["external_scn_capture"]),
                    "external_scn_capture needs one stable capture name")
            known.add(step["external_scn_capture"])
        elif "wait_grant_state" in step:
            wanted = step["wait_grant_state"]
            require(set(step) == {"wait_grant_state", "deadline_seconds"}
                    and isinstance(wanted, dict) and set(wanted) == {"scope_digest", "state"}
                    and wanted["state"] in {"expired", "revoked", "suspended"}
                    and isinstance(wanted["scope_digest"], str)
                    and CAPTURE.fullmatch(wanted["scope_digest"])
                    and CAPTURE.fullmatch(wanted["scope_digest"]).group(1) in known
                    and type(step["deadline_seconds"]) is int and 1 <= step["deadline_seconds"] <= 120,
                    "wait_grant_state needs a captured scope digest, a terminal state and a 1..120 s deadline")
        elif "tools_listed" in step:
            require(set(step) == {"tools_listed"} and isinstance(step["tools_listed"], list)
                    and step["tools_listed"]
                    and all(isinstance(name, str) and name for name in step["tools_listed"]),
                    "tools_listed needs a nonempty list of tool names")
        elif "kill_served_sessions" in step:
            # Fault injection is confined to the exact run-owned owner's sessions.
            require(set(step) == {"kill_served_sessions"} and step["kill_served_sessions"] == "${owner}"
                    and case["case_id"].startswith("w4_request_grant_")
                    and case.get("profile_variant") == "synthetic_owner_rw",
                    "kill_served_sessions is reserved for run-owned W13 grant cases")
        elif "fixture_ddl" in step:
            # Mid-case drift injection: only a trigger on a run-owned table of a W13 grant case.
            ddl = step["fixture_ddl"]
            require(set(step) == {"fixture_ddl"} and isinstance(ddl, list) and 1 <= len(ddl) <= 2
                    and all(isinstance(action, dict) and set(action) == {"sql"}
                            and isinstance(action["sql"], str)
                            and grant_relations.run_owned_trigger_ddl(action["sql"]) for action in ddl)
                    and case["case_id"].startswith("w4_request_grant_")
                    and case.get("profile_variant") == "synthetic_owner_rw",
                    "fixture_ddl is reserved for a run-owned trigger in a W13 grant case")
        elif "grant_race" in step or "grant_battery" in step:
            # W13 races and metamorphic relations: run-owned grant cases only.
            try:
                if "grant_race" in step:
                    grant_relations.validate_race(case, step, index, steps)
                else:
                    grant_relations.validate_battery(case, step, POLICY_GRANT_PREDICATES)
            except grant_relations.RelationError as exc:
                raise DriverError(str(exc)) from exc
            for name in CAPTURE.findall(compact(step)):
                require(name in known, f"step uses capture {name} before it is recorded")
        elif "wait_level" in step:
            require(set(step) == {"wait_level", "deadline_seconds"}
                    and step["wait_level"] in LEVELS
                    and type(step["deadline_seconds"]) is int and 1 <= step["deadline_seconds"] <= 120,
                    "wait_level step needs a level and a 1..120 s deadline")
        elif "audit_report" in step:
            require(set(step) == {"audit_report"} and isinstance(step["audit_report"], dict)
                    and set(step["audit_report"]) == {"contains"}
                    and isinstance(step["audit_report"]["contains"], list)
                    and step["audit_report"]["contains"]
                    and all(isinstance(item, str) and item for item in step["audit_report"]["contains"]),
                    "audit_report step needs a nonempty contains list")
        elif "audit_record" in step:
            require(set(step) == {"audit_record"} and isinstance(step["audit_record"], dict)
                    and {"tool", "outcome"} <= step["audit_record"].keys()
                    and set(step["audit_record"]) <= {
                        "tool", "danger_level", "decision", "outcome", "rows_affected", "sql_preview"
                    }
                    and all(isinstance(value, str) for key, value in step["audit_record"].items()
                            if key != "rows_affected")
                    and ("rows_affected" not in step["audit_record"]
                         or type(step["audit_record"]["rows_affected"]) is int),
                    "audit_record step needs exact readable audit fields")
        else:
            require(set(step) == {"audit_records"} and isinstance(step["audit_records"], list)
                    and 1 <= len(step["audit_records"]) <= 4,
                    "audit_records step needs 1..4 exact records")
            for expected in step["audit_records"]:
                validate_steps({**case, "steps": [{"audit_record": expected}]})
    try:
        grant_relations.validate_phases(steps)
    except grant_relations.RelationError as exc:
        raise DriverError(str(exc)) from exc
    for name in CAPTURE.findall(compact(case["call"]["arguments"])):
        require(name in known, f"call uses capture {name} that no step records")


def validate_oauth_scope(case, scope):
    # OAuth exists only on Streamable HTTP; a stdio case cannot narrow a bearer.
    require(case["transports"] == ["http"] and scope in OAUTH_STEP_SCOPES,
            "oauth_scope needs an HTTP-only case and a known synthetic scope string")


@contextlib.contextmanager
def oauth_scope(client, scope):
    if scope is None:
        yield
        return
    require(isinstance(client, HttpClient) or hasattr(client, "request_scope"),
            "oauth_scope needs the HTTP client")
    client.request_scope = scope
    try:
        yield
    finally:
        client.request_scope = None


def grant_state_reached(structured, scope_digest, target):
    """One status observation of a captured grant: True at `target`, False while still active."""
    grants = structured.get("grants") if isinstance(structured, dict) else None
    require(isinstance(grants, list), "grant status returned no grants list")
    matching = [grant for grant in grants
                if isinstance(grant, dict) and grant.get("scope_digest") == scope_digest]
    require(len(matching) == 1, f"grant status lists {len(matching)} entries for the captured scope")
    state = matching[0].get("state")
    if state == target:
        return True
    require(state == "active", f"grant became {state!r}, never {target!r}")
    return False


def verify_expect_shape(expect):
    require(isinstance(expect, dict) and len(EXPECT_KINDS & expect.keys()) == 1,
            "expect must select one verification mode")
    require(set(expect) <= EXPECT_KINDS | {"ora_code", "reason_code", "json_keys", "awr_timeline_exact", "deprecations",
                                           "golden_pointer"}, "unknown expect key")
    # A golden may freeze one sub-document of a result whose remainder is
    # volatile (a preview's single-use confirmation token, for example).
    require("golden_pointer" not in expect
            or ("golden" in expect and isinstance(expect["golden_pointer"], str)
                and expect["golden_pointer"].startswith("/") and len(expect["golden_pointer"]) > 1),
            "golden_pointer needs golden and a nonempty JSON pointer")
    if "deprecations" in expect:
        require(isinstance(expect["deprecations"], list) and all(
            isinstance(note, dict) and set(note) == {"argument", "canonical", "removal", "note"}
            and all(isinstance(value, str) and value for value in note.values())
            for note in expect["deprecations"]), "deprecations must be exact metadata notes")
    if "json_keys" in expect:
        require("json_subset" in expect and isinstance(expect["json_keys"], list)
                and expect["json_keys"] and all(isinstance(key, str) and key for key in expect["json_keys"])
                and len(set(expect["json_keys"])) == len(expect["json_keys"])
                and set(expect["json_subset"]) <= set(expect["json_keys"]),
                "json_keys needs distinct exact keys covering the JSON subset")
    if "awr_timeline_exact" in expect:
        require("json_subset" in expect and expect["awr_timeline_exact"] is True,
                "awr_timeline_exact must be true with json_subset")
    require("ora_code" not in expect or "error_class" in expect, "ora_code needs error_class")
    require("reason_code" not in expect or ("error_class" in expect and isinstance(expect["reason_code"], str)),
            "reason_code needs error_class and a string value")
    if "error_classes" in expect:
        require(isinstance(expect["error_classes"], list) and expect["error_classes"]
                and all(isinstance(item, str) and item for item in expect["error_classes"]),
                "error_classes needs one or more exact class names")
    if "ora_code" in expect:
        require(type(expect["ora_code"]) is int and expect["ora_code"] > 0,
                "ora_code must be a positive integer")
    if "rows" in expect:
        require(isinstance(expect["rows"], list), "rows expectation must be an array")
    if "json_subset" in expect:
        require(isinstance(expect["json_subset"], dict) and expect["json_subset"],
                "json_subset must be a nonempty object")
        subset = expect["json_subset"]
        if "error_class" in subset:
            require(isinstance(subset["error_class"], str) and subset["error_class"],
                    "JSON refusal needs an exact error class")
            require("isError" not in subset or subset["isError"] is True,
                    "JSON refusal cannot expect isError=false")
        elif "isError" in subset:
            require(subset["isError"] is False,
                    "JSON refusal needs an exact error class")
    if "golden" in expect or "goldens" in expect:
        names = [expect["golden"]] if "golden" in expect else expect["goldens"]
        require(isinstance(names, list) and len(names) == (1 if "golden" in expect else 2),
                "goldens needs exactly two terminal-outcome golden names")
        for name in names:
            require(isinstance(name, str) and name.count("${lane}") <= 1,
                    "invalid golden filename")
            lanes = (("free23", "xe18", "xe21") if "${lane}" in name else (None,))
            for lane in lanes:
                concrete = name if lane is None else name.replace("${lane}", lane)
                golden_path(ROOT / "tests/golden/w4", concrete)


def merge_expectation(base, overlay):
    if isinstance(base, dict) and isinstance(overlay, dict):
        merged = dict(base)
        for key, value in overlay.items():
            merged[key] = merge_expectation(merged[key], value) if key in merged else value
        return merged
    if isinstance(base, list) and isinstance(overlay, list):
        require(len(base) == len(overlay), "version expectation list lengths differ")
        return [merge_expectation(left, right) for left, right in zip(base, overlay)]
    return overlay


def expected_for_case(case, capabilities):
    if not set(case["requires"]) <= capabilities:
        return case["on_unsupported"]
    by_version = case.get("expect_by_version")
    if by_version is None:
        return case["expect"]
    version = "23" if "version:23" in capabilities else "pre23"
    return merge_expectation(case["expect"], by_version[version])


def load_cases():
    cases, seen = [], set()
    vocabulary = set(json.loads(CAPABILITIES.read_text())["vocabulary"])
    for path in sorted(CASES.glob("*.json")):
        if path.name in {"schema.json", "aliases.json"}:
            continue
        data = json.loads(path.read_text())
        require(isinstance(data, list), f"{path.name}: family must be an array")
        for value in data:
            case = validate_case(value, path.name)
            optional = case.get("skip_when_capability_missing", {})
            require(isinstance(optional, dict) and set(optional) <= set(case.get("environment_skips", []))
                    and set(optional.values()) <= vocabulary, f"{case['case_id']}: invalid capability skip")
            require(set(case["requires"]) <= vocabulary,
                    f"{case['case_id']}: unknown capability requirement")
            require(case["case_id"] not in seen, f"duplicate case_id {case['case_id']}")
            seen.add(case["case_id"])
            cases.append(case)
    for value in aliases.load_rules(sys.modules[__name__])["cases"]:
        case = validate_case(value, "aliases.json")
        require(case["case_id"] not in seen, f"duplicate case_id {case['case_id']}")
        seen.add(case["case_id"])
        cases.append(case)
    # Preview-only goldens run before their source scenarios create the same targets.
    additions = [*impact.goldens(cases), *impact.differential_cases(cases)]
    for case in additions:
        validate_case(case, "impact")
        require(case["case_id"] not in seen and set(case["requires"]) <= vocabulary,
                f"duplicate or unsupported impact case {case['case_id']}")
        seen.add(case["case_id"])
    return additions + cases


def verify_tier_c_skips(lane, skips, reported):
    """Only a case's declared, absent lane capability can excuse an optional skip."""
    require(isinstance(skips, list), "tier-C optional skips must be a list")
    if not skips:
        return
    matrix = json.loads(CAPABILITIES.read_text())
    declared = declared_capabilities(matrix["lanes"][lane])
    require(isinstance(reported, list) and all(isinstance(item, str) for item in reported)
            and set(reported) <= set(matrix["vocabulary"])
            and {key for key in declared if key.startswith(("version:", "edition:"))} <= set(reported),
            f"{lane}: optional skip lacks matching lane capabilities")
    cases = {case["case_id"]: case for case in load_cases()}
    seen = set()
    for row in skips:
        require(isinstance(row, dict) and set(row) == {"case_id", "transport", "code"}
                and all(isinstance(value, str) for value in row.values()), "invalid tier-C skip record")
        key = (row["case_id"], row["transport"])
        case = cases.get(key[0])
        require(key not in seen and case and key[1] in case["transports"], f"invalid tier-C skip {key}")
        seen.add(key)
        capability = case.get("skip_when_capability_missing", {}).get(row["code"])
        require(capability and capability not in declared and capability not in reported,
                f"{key}: {row['code']} is not a declared absent capability on {lane}")


def contract_baselines(cases):
    result = {}
    for case in cases:
        baseline = case["call"].get("contract_baseline")
        if baseline is not None:
            previous = result.setdefault(case["tool"], baseline)
            require(previous == baseline,
                    f"conflicting contract baselines for {case['tool']}")
    return result


class StdioClient:
    def __init__(self, binary, profile, env, observe=None):
        self.observe = observe
        command = [str(binary), "serve", "--allow-no-auth"]
        if profile is not None:
            command.extend(["--profile", profile])
        self.process = subprocess.Popen(
            command,
            env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, bufsize=1)
        # The broker appends this session's terminal lane_lifecycle record to the
        # client's own audit ledger after the proxy process has already exited.
        self.audit_path = (Path(env["XDG_STATE_HOME"]) / "oraclemcp/audit/audit.jsonl"
                           if env and env.get("XDG_STATE_HOME") else None)
        self.closed_at_audit = None
        self.lines = queue.Queue()
        self.stderr_tail = collections.deque(maxlen=20)
        self.notifications = []
        self.notifications_lock = threading.Condition()
        self.next_id = 0
        self.id_lock = threading.Lock()
        self.readers = [threading.Thread(target=read, daemon=True) for read in (self._read, self._drain)]
        for reader in self.readers:
            reader.start()

    def _read(self):
        for line in self.process.stdout:
            if self.observe:
                self.observe(line)
            self.lines.put(line)
        self.lines.put(None)

    def _drain(self):
        for line in self.process.stderr:
            if self.observe:
                self.observe(line)
            self.stderr_tail.append(line.rstrip())

    def rpc(self, method, params=None, raw_arguments=None):
        request_id = self.send_request(method, params, raw_arguments)
        return self.receive_reply(request_id, method)

    def allocate_id(self):
        """The next JSON-RPC id; threads sharing this client never get the same one."""
        with self.id_lock:
            self.next_id += 1
            return self.next_id

    def send_request(self, method, params=None, raw_arguments=None):
        request_id = self.allocate_id()
        if raw_arguments is None:
            request = {"jsonrpc": "2.0", "id": request_id, "method": method}
            if params is not None:
                request["params"] = params
            frame = compact(request)
        else:
            require(method == "tools/call", "raw arguments only supported for tools/call")
            frame = (f'{{"jsonrpc":"2.0","id":{request_id},"method":"tools/call",'
                     f'"params":{{"name":{json.dumps(params["name"])},"arguments":{raw_arguments}}}}}')
        self.process.stdin.write(frame + "\n")
        self.process.stdin.flush()
        return request_id

    def receive_reply(self, request_id, method):
        deadline = time.monotonic() + 45
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, f"stdio timeout for {method}; exit={self.process.poll()}; stderr={list(self.stderr_tail)}")
            try:
                line = self.lines.get(timeout=remaining)
            except queue.Empty as exc:
                raise DriverError(f"stdio timeout for {method}; exit={self.process.poll()}; stderr={list(self.stderr_tail)}") from exc
            if line is None:
                raise DriverError(f"stdio server closed before {method}; exit={self.process.poll()}; stderr={list(self.stderr_tail)}")
            reply = json.loads(line)
            if reply.get("id") == request_id:
                return reply
            if "method" in reply:
                with self.notifications_lock:
                    self.notifications.append(reply)
                    self.notifications_lock.notify_all()

    def notifications_since(self, start):
        with self.notifications_lock:
            return list(self.notifications[start:])

    def notification_count(self):
        with self.notifications_lock:
            return len(self.notifications)

    def notify(self, method, params=None):
        frame = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            frame["params"] = params
        self.process.stdin.write(compact(frame) + "\n")
        self.process.stdin.flush()

    def malformed_frame(self):
        self.process.stdin.write('{"jsonrpc":"2.0","id":910001,"method":\n')
        self.process.stdin.flush()
        try:
            line = self.lines.get(timeout=10)
        except queue.Empty as exc:
            raise DriverError("stdio malformed frame got no bounded response") from exc
        require(line is not None, "stdio server exited on malformed frame")
        return json.loads(line)

    def close(self):
        if self.process.poll() is None:
            if self.audit_path is not None and self.closed_at_audit is None:
                self.closed_at_audit = len(audit_records(self.audit_path))
            self.process.stdin.close()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                self.process.wait(timeout=10)

    def await_lifecycle(self, timeout=30, interval=0.05):
        """Block until the broker has audited this closed session's lane close.

        The proxy exits before the broker's per-session close appends its
        `lane_lifecycle` (`server_shutdown`) record. Without this barrier the
        record lands in whichever case takes its audit offset next. Closes are
        sequential and every earlier close was awaited, so the first such record
        after this client's close offset is this session's.
        """
        if self.closed_at_audit is None:
            return None
        deadline = time.monotonic() + timeout
        while True:
            for record in audit_records(self.audit_path)[self.closed_at_audit:]:
                if (record.get("tool") == "lane_lifecycle"
                        and record.get("cancel", {}).get("reason") == "server_shutdown"):
                    self.closed_at_audit = None
                    return record
            require(time.monotonic() < deadline,
                    f"closed stdio session wrote no lane_lifecycle record within {timeout}s "
                    f"(audit offset {self.closed_at_audit}); stderr={list(self.stderr_tail)}")
            time.sleep(interval)


def retire_client(client):
    """Close a client and wait until its session's close is fully audited."""
    client.close()
    if isinstance(client, StdioClient):
        client.await_lifecycle()


class PendingHttpRpc:
    """A JSON-RPC request already transmitted on its own connection, reply not yet read."""

    def __init__(self, method, request_id, connection):
        self.method, self.request_id, self.connection = method, request_id, connection

    def answered(self):
        """Whether reply bytes are already waiting on the connection (never blocks)."""
        return bool(select.select([self.connection.sock], [], [], 0)[0])

    def close(self):
        self.connection.close()


class HttpClient:
    def __init__(self, binary, profile, env, port, secret, audience, streaming=False, observe=None):
        self.observe = observe
        self.port, self.secret, self.audience = port, secret, audience
        self.session_id = None
        self.next_id = 0
        self.id_lock = threading.Lock()
        self.session_ids = {}
        self.session_lock = threading.Lock()
        self.notifications = []
        self.notifications_lock = threading.Lock()
        self.last_response_frames = []
        self.stderr_tail = collections.deque(maxlen=20)
        command = [str(binary), "--json", "serve", "--listen", f"127.0.0.1:{port}"]
        if not streaming:
            command.append("--http-json-response")
        if profile is None:
            command.append("--allow-no-auth")
        else:
            command.extend(["--profile", profile])
        self.process = subprocess.Popen(
            command,
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True)
        self.readers = [threading.Thread(target=self._drain, args=(stream, tail), daemon=True)
                        for stream, tail in ((self.process.stdout, None), (self.process.stderr, self.stderr_tail))]
        for reader in self.readers:
            reader.start()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            require(self.process.poll() is None,
                    f"HTTP server exited before readiness: {list(self.stderr_tail)}")
            try:
                status, _, _ = self._request("GET", "/healthz" if profile is None else "/readyz", None, auth=False)
                if status == 200:
                    return
            except (OSError, http.client.HTTPException):
                pass
            time.sleep(0.1)
        raise DriverError(f"HTTP readiness deadline expired: {list(self.stderr_tail)}")

    def _drain(self, stream, tail):
        for line in stream:
            if self.observe:
                self.observe(line)
            if tail is not None:
                tail.append(line.rstrip())

    @staticmethod
    def _b64(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode()

    request_scope = None

    def token(self, scope=None, expires_in=900):
        if scope is None:
            scope = self.request_scope or "oracle:read oracle:admin"
        header = self._b64(b'{"alg":"HS256","typ":"at+jwt"}')
        now = int(time.time())
        claims = {"iss": "https://synthetic-w4.invalid", "aud": self.audience,
                  "exp": now + expires_in, "iat": now, "sub": "synthetic-w4-client",
                  "client_id": "w4-driver", "jti": secrets.token_hex(8), "scope": scope}
        payload = self._b64(compact(claims).encode())
        body = f"{header}.{payload}"
        signature = self._b64(hmac.new(self.secret.encode(), body.encode(), hashlib.sha256).digest())
        return f"{body}.{signature}"

    def _request(self, method, path, body, auth=True, token=None,
                 session_id=CURRENT_SESSION):
        return self._receive(self._send(method, path, body, auth, token, session_id))

    def _send(self, method, path, body, auth=True, token=None, session_id=CURRENT_SESSION):
        """Open a connection and transmit the whole request; `_receive` reads the reply."""
        headers = {"Accept": "application/json, text/event-stream",
                   "Content-Type": "application/json"}
        if auth and self.secret is not None:
            headers["Authorization"] = f"Bearer {token or self.token()}"
        selected_session = self.session_id if session_id is CURRENT_SESSION else session_id
        if selected_session:
            headers["mcp-session-id"] = selected_session
            headers["mcp-protocol-version"] = PROTOCOL
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        try:
            connection.request(method, path, body=body, headers=headers)
        except BaseException:
            connection.close()
            raise
        return connection

    def _receive(self, connection):
        try:
            response = connection.getresponse()
            body = response.read()
            if self.observe:
                self.observe(body)
            return response.status, dict((key.lower(), value) for key, value in response.getheaders()), body
        finally:
            connection.close()

    def allocate_id(self):
        """The next JSON-RPC id; threads sharing this client never get the same one."""
        with self.id_lock:
            self.next_id += 1
            return self.next_id

    def rpc(self, method, params=None, raw_arguments=None):
        return self.finish_rpc(self.send_rpc(method, params, raw_arguments))

    def send_rpc(self, method, params=None, raw_arguments=None):
        """Transmit one JSON-RPC request in full and return it pending; `finish_rpc` reads the reply."""
        request_id = self.allocate_id()
        if raw_arguments is None:
            request = {"jsonrpc": "2.0", "id": request_id, "method": method}
            if params is not None:
                request["params"] = params
            frame = compact(request)
        else:
            require(method == "tools/call", "raw arguments only supported for tools/call")
            frame = (f'{{"jsonrpc":"2.0","id":{request_id},"method":"tools/call",'
                     f'"params":{{"name":{json.dumps(params["name"])},"arguments":{raw_arguments}}}}}')
        return PendingHttpRpc(method, request_id, self._send("POST", "/mcp", frame.encode()))

    def finish_rpc(self, pending):
        status, headers, body = self._receive(pending.connection)
        # `SESSION_BUSY` is a JSON-RPC tool error carried with HTTP 429 so
        # clients can honor Retry-After without losing the typed envelope.
        require(status in {200, 429}, f"HTTP {pending.method} returned {status}")
        if pending.method == "initialize":
            self.session_id = headers.get("mcp-session-id")
            require(self.session_id, "stateful HTTP initialize lacked session id")
        return self.decode_body(body, self)

    @staticmethod
    def decode_body(body, client=None):
        try:
            decoded = json.loads(body)
            if client is not None:
                client.last_response_frames = [decoded]
            return decoded
        except json.JSONDecodeError:
            frames = [json.loads(line[6:]) for line in body.decode().splitlines()
                      if line.startswith("data: ") and line[6:] != "null"]
            require(frames, "HTTP SSE response had no JSON frame")
            if client is not None:
                client.last_response_frames = frames
                with client.notifications_lock:
                    client.notifications.extend(frame for frame in frames if "method" in frame)
            replies = [frame for frame in frames if "id" in frame]
            require(replies, "HTTP SSE response had no JSON-RPC reply")
            return replies[-1]

    def notifications_since(self, start):
        with self.notifications_lock:
            return list(self.notifications[start:])

    def notification_count(self):
        with self.notifications_lock:
            return len(self.notifications)

    def notify(self, method, params=None):
        request = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            request["params"] = params
        frame = compact(request).encode()
        status, _, _ = self._request("POST", "/mcp", frame)
        require(status in {200, 202}, f"HTTP notification returned {status}")

    def malformed_frame(self):
        status, _, body = self._request(
            "POST", "/mcp", b'{"jsonrpc":"2.0","id":910001,"method":')
        require(status in {200, 400}, f"HTTP malformed frame returned {status}")
        return self.decode_body(body)

    def new_session(self):
        request = compact({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"protocolVersion": PROTOCOL, "capabilities": {},
                                      "clientInfo": {"name": "w4-parallel-client", "version": "1"}}}).encode()
        status, headers, body = self._request("POST", "/mcp", request, session_id=None)
        require(status == 200 and self.decode_body(body).get("result", {}).get("protocolVersion") == PROTOCOL,
                "parallel HTTP initialize failed")
        session_id = headers.get("mcp-session-id")
        require(session_id, "parallel HTTP session id missing")
        notification = compact({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode()
        status, _, _ = self._request("POST", "/mcp", notification, session_id=session_id)
        require(status in {200, 202}, "parallel HTTP initialized notification failed")
        with self.session_lock:
            self.session_ids[session_id] = 1
        return session_id

    def session_rpc(self, session_id, method, params=None):
        with self.session_lock:
            require(session_id in self.session_ids, "unknown parallel HTTP session")
            self.session_ids[session_id] += 1
            request_id = self.session_ids[session_id]
        request_object = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            request_object["params"] = params
        request = compact(request_object).encode()
        status, headers, body = self._request("POST", "/mcp", request, session_id=session_id)
        if status == 429:
            response = self.decode_body(body)
            verify_expect({"error_class": "RATE_LIMITED"}, response)
            delay = tool_payload(response)["structuredContent"]["retry_after_ms"]
            require(type(delay) is int and delay > 0 and
                    headers.get("retry-after") == str((delay + 999) // 1000),
                    "HTTP retry hint must match the lane's replenishment time")
            return response
        require(status == 200, f"parallel HTTP {method} returned {status}")
        return self.decode_body(body)

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)


class BarrierPool:
    """Named, bounded synchronization for concurrent external clients."""

    def __init__(self):
        self.lock = threading.Lock()
        self.barriers = {}

    def wait(self, name, parties, timeout=30):
        require(isinstance(name, str) and name and 1 <= parties <= 32, "invalid barrier")
        with self.lock:
            existing = self.barriers.get(name)
            if existing is None:
                existing = threading.Barrier(parties)
                self.barriers[name] = existing
            require(existing.parties == parties, "barrier party count changed")
        try:
            return existing.wait(timeout=timeout)
        except threading.BrokenBarrierError as exc:
            raise DriverError(f"barrier {name} timed out") from exc


def initialize(client):
    reply = client.rpc("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                      "clientInfo": {"name": "w4-external-client", "version": "1"}})
    require(reply.get("result", {}).get("protocolVersion") == PROTOCOL,
            "initialize did not negotiate pinned MCP protocol")
    client.notify("notifications/initialized")


def list_tools(client):
    reply = client.rpc("tools/list")
    require("error" not in reply, "tools/list returned JSON-RPC error")
    tools = reply.get("result", {}).get("tools")
    require(isinstance(tools, list) and tools, "tools/list returned no descriptors")
    names = [tool.get("name") for tool in tools]
    require(all(isinstance(name, str) and name for name in names), "invalid tool name")
    require(len(names) == len(set(names)), "duplicate tool names in tools/list")
    return {tool["name"]: tool for tool in tools}


def elevate(client, level):
    if level == "READ_ONLY":
        return
    preview = tool_payload(client.rpc("tools/call", {
        "name": "oracle_set_session_level", "arguments": {"level": level}}))
    require(preview.get("isError") is not True, f"{level} preview refused")
    token = preview.get("structuredContent", {}).get("confirmation", {}).get("confirm")
    require(isinstance(token, str) and token, f"{level} preview lacked confirmation")
    applied = tool_payload(client.rpc("tools/call", {
        "name": "oracle_set_session_level",
        "arguments": {"level": level, "execute": True, "confirm": token}}))
    require(applied.get("isError") is not True and
            applied.get("structuredContent", {}).get("changed") is True,
            f"{level} step-up did not apply")


def pick_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


# The shipped per-lane preview budget (default 30/min) is product behaviour,
# but one W4 shard issues hundreds of previews per lane and minute. Lab
# profiles therefore declare an explicit higher budget, except `{lane}_owner_rw`:
# the rate probe uses that profile to prove the default 30/min refusal.
W4_LAB_PREVIEW_RATE_PER_MINUTE = 6000
W4_DEFAULT_RATE_PROFILE_SUFFIX = "_owner_rw"


def write_lab_config(path, lane, dsn, port, owner=None, cross=None,
                     metadata_pool=False, metadata_read_only_transaction=None,
                     diagnostics_pack_licensed=False, impact_dependency_timeout_ms=None):
    dependency_limit = ("" if impact_dependency_timeout_ms is None
                        else f"impact_dependency_timeout_ms = {impact_dependency_timeout_ms}\n")
    audience = f"http://127.0.0.1:{port}/mcp"
    content = f'''schema_version = 2
default_profile = "{lane}"

[http.oauth]
resource = "{audience}"
allowed_issuers = ["https://synthetic-w4.invalid"]
authorization_servers = ["https://synthetic-w4.invalid"]
required_scopes = ["oracle:read"]
hs256_secret_ref = "env:W4_OAUTH_SECRET"

[[profiles]]
name = "{lane}"
description = "synthetic W4 disposable lab lane"
{dependency_limit}connect_string = "{dsn}"
username = "system"
credential_ref = "env:W4_DB_PASSWORD"
max_level = "ADMIN"
default_level = "READ_ONLY"

[profiles.masking]
mask_unknown_default = true

[[profiles.masking.rules]]
column_match = {{ column = "SECRET_TEXT" }}
action = "mask"
tag = "w4.synthetic.mask"

[[profiles]]
name = "{lane}_protected"
description = "synthetic W4 protected profile: pinned at READ_ONLY"
connect_string = "{dsn}"
username = "system"
credential_ref = "env:W4_DB_PASSWORD"
protected = true
max_level = "READ_ONLY"
default_level = "READ_ONLY"

[[profiles]]
name = "{lane}_capped"
description = "synthetic W4 writable profile whose ceiling is READ_WRITE"
connect_string = "{dsn}"
username = "system"
credential_ref = "env:W4_DB_PASSWORD"
max_level = "READ_WRITE"
default_level = "READ_ONLY"

[profiles.masking]
mask_unknown_default = true

[[profiles]]
name = "{lane}_raw"
description = "synthetic W4 type-fidelity fixtures only"
connect_string = "{dsn}"
username = "system"
credential_ref = "env:W4_DB_PASSWORD"
max_level = "READ_ONLY"
default_level = "READ_ONLY"

[[profiles]]
name = "{lane}_licensed"
description = "synthetic W4 Diagnostics Pack profile; attestation comes from the explicit CLI option"
connect_string = "{dsn}"
username = "system"
credential_ref = "env:W4_DB_PASSWORD"
max_level = "ADMIN"
default_level = "READ_ONLY"
diagnostics_pack_licensed = {str(diagnostics_pack_licensed).lower()}
'''
    content += f'''
[[profiles]]
name = "{lane}_short_admin"
description = "synthetic W4 two-second pinned-session queue deadline"
connect_string = "{dsn}"
username = "system"
credential_ref = "env:W4_DB_PASSWORD"
max_level = "ADMIN"
default_level = "READ_ONLY"
call_timeout_seconds = 2

'''
    if owner is not None:
        require(re.fullmatch(r"W4O_W4[0-9]{4}[A-F0-9]{6}", owner) is not None,
                "owner profile must name the exact W4 fixture")
        run_owner_suffix = owner.removeprefix("W4O_")
        content += f'''
[[profiles]]
name = "{lane}_trusted_views"
description = "synthetic W4 profile for recursive trusted application-view proof"
connect_string = "{dsn}"
username = "system"
credential_ref = "env:W4_DB_PASSWORD"
max_level = "READ_ONLY"
default_level = "READ_ONLY"
trusted_views = ["{owner}.V35_INNER_{run_owner_suffix}", "{owner}.V35_OUTER_{run_owner_suffix}", "{owner}.V35_SIDE_{run_owner_suffix}", "{owner}.V35_UOUT_{run_owner_suffix}", "{owner}.V35_VPD_{run_owner_suffix}", '{owner}."v35 quoted {run_owner_suffix}"']
trusted_policy_functions = ["{owner}.PKG_W4_{run_owner_suffix}.POLICY_FN", "{owner}.F34_PURE_{run_owner_suffix}", "{owner}.F34_WRITE_{run_owner_suffix}", "{owner}.F34_AUTO_{run_owner_suffix}", "{owner}.F34_CALL_{run_owner_suffix}", "{owner}.F34_LOCK_{run_owner_suffix}"]

[[profiles]]
name = "{lane}_owner"
description = "synthetic W4 disposable owner fixture"
connect_string = "{dsn}"
username = "{owner}"
credential_ref = "env:W4_OWNER_PASSWORD"
max_level = "READ_ONLY"
default_level = "READ_ONLY"
'''
        content += f'''
[[profiles]]
name = "{lane}_owner_short"
description = "run-owned W4 pure long read with a two-second whole-request budget"
connect_string = "{dsn}"
username = "{owner}"
credential_ref = "env:W4_OWNER_PASSWORD"
max_level = "READ_ONLY"
default_level = "READ_ONLY"
call_timeout_seconds = 2

[[profiles]]
name = "{lane}_owner_rw"
description = "synthetic W4 disposable owner fixture for explicit EXPLAIN write tests"
connect_string = "{dsn}"
username = "{owner}"
credential_ref = "env:W4_OWNER_PASSWORD"
max_level = "ADMIN"
default_level = "READ_ONLY"

[[profiles]]
name = "{lane}_owner_policy"
description = "run-owned W13 sql_policy profile: a level floor and a row predicate on exact fixture tables"
connect_string = "{dsn}"
username = "{owner}"
credential_ref = "env:W4_OWNER_PASSWORD"
max_level = "ADMIN"
default_level = "READ_ONLY"

[profiles.sql_policy]
version = 1

[[profiles.sql_policy.rules]]
id = "w4-grant-floor"
match = {{ schema = "{owner}", object = "{POLICY_GRANT_CASES["w4_request_grant_policy_require_level_holds"]}{run_owner_suffix}", verb = "update" }}
effect = {{ kind = "require_level", level = "READ_WRITE" }}

[[profiles.sql_policy.rules]]
id = "w4-grant-q"
match = {{ schema = "{owner}", object = "{POLICY_GRANT_CASES["w4_request_grant_policy_and_grant_predicates_conjoined"]}{run_owner_suffix}", verb = "update" }}
effect = {{ kind = "require_predicate", sql_fragment = "{POLICY_GRANT_PREDICATES["w4_request_grant_policy_and_grant_predicates_conjoined"]}" }}

[[profiles.sql_policy.rules]]
id = "w4-grant-mr-q"
match = {{ schema = "{owner}", object = "{POLICY_GRANT_CASES["w4_request_grant_mr_rewrite_subset_of_p"]}{run_owner_suffix}", verb = "update" }}
effect = {{ kind = "require_predicate", sql_fragment = "{POLICY_GRANT_PREDICATES["w4_request_grant_mr_rewrite_subset_of_p"]}" }}
'''
    if cross is not None:
        require(re.fullmatch(r"W4X_W4[0-9]{4}[A-F0-9]{6}", cross) is not None,
                "cross profile must name the exact W4 fixture")
        limited = limited_name(cross.removeprefix("W4X_"))
        for suffix, description, username, credential in (
            ("cross_rw", "cross-schema reader with the documented dictionary grant", cross, "W4_CROSS_PASSWORD"),
            ("cross_rw_no_dictionary", "cross-schema reader without dictionary privileges", limited, "W4_LIMITED_PASSWORD"),
        ):
            content += f'''
[[profiles]]
name = "{lane}_{suffix}"
description = "synthetic W4 {description}"
connect_string = "{dsn}"
username = "{username}"
credential_ref = "env:{credential}"
max_level = "ADMIN"
default_level = "READ_ONLY"
'''
        content += f'''
[[profiles]]
name = "{lane}_cross_rw_strict"
description = "synthetic W4 least-privilege cross-schema reader requiring complete hard-parse evidence"
connect_string = "{dsn}"
username = "{limited}"
credential_ref = "env:W4_LIMITED_PASSWORD"
max_level = "ADMIN"
default_level = "READ_ONLY"
require_hard_parse_evidence = true
'''
        content += f'''
[[profiles]]
name = "{lane}_cross_security"
description = "synthetic W4 least-privilege read profile with default security evidence behavior"
connect_string = "{dsn}"
username = "{limited}"
credential_ref = "env:W4_LIMITED_PASSWORD"
max_level = "READ_ONLY"
default_level = "READ_ONLY"
'''
        content += f'''
[[profiles]]
name = "{lane}_cross_security_strict"
description = "synthetic W4 least-privilege read profile requiring security catalog evidence"
connect_string = "{dsn}"
username = "{limited}"
credential_ref = "env:W4_LIMITED_PASSWORD"
max_level = "READ_ONLY"
default_level = "READ_ONLY"
require_security_feature_evidence = true
'''
    sections = content.split("[[profiles]]\n")
    default_rate_name = f'name = "{lane}{W4_DEFAULT_RATE_PROFILE_SUFFIX}"\n'
    for index in range(1, len(sections)):
        if not sections[index].startswith(default_rate_name):
            sections[index] = (f"preview_rate_per_minute = {W4_LAB_PREVIEW_RATE_PER_MINUTE}\n"
                               + sections[index])
    content = "[[profiles]]\n".join(sections)
    if metadata_pool or metadata_read_only_transaction is not None:
        # Keep the same physical pool in baseline/off/on proofs. The baseline
        # binary predates the option, so omit its key when no mode was selected.
        sections = content.split("[[profiles]]\n")
        for index in range(1, len(sections)):
            if metadata_read_only_transaction is not None:
                value = str(metadata_read_only_transaction).lower()
                sections[index] = f"metadata_read_only_transaction = {value}\n" + sections[index]
            if metadata_pool:
                sections[index] += "\n[profiles.pool]\nmax_size = 2\nmin_idle = 0\n"
        content = "[[profiles]]\n".join(sections)
    path.write_text(content)
    return audience


def edition_registry_tools(binary, transport, env, lane, dsn, fixture_id, normal):
    """Read the gated descriptor without changing the profile or state of the case client."""
    tool = "oracle_change_request"
    require(tool not in normal, f"{tool} advertised by the opt-out profile")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        config = root / "profiles.toml"
        port = pick_port()
        audience = write_lab_config(config, lane, dsn, port)
        profile = lane + "_edition_registry"
        with config.open("a") as out:
            out.write(f'\n[[profiles]]\nname = "{profile}"\nbase = "{lane}"\n'
                      'max_level = "DDL"\nedition_change_requests = true\n')
            if fixture_id:
                out.write(f'username = "W4O_{fixture_id}"\ncredential_ref = "env:W4_OWNER_PASSWORD"\n')
        scoped_env = {**env, "ORACLEMCP_CONFIG": str(config), "XDG_STATE_HOME": str(root / "state")}
        probe = None
        try:
            probe = (StdioClient(binary, profile, scoped_env) if transport == "stdio"
                     else HttpClient(binary, profile, scoped_env, port, env["W4_OAUTH_SECRET"], audience))
            initialize(probe)
            enabled = list_tools(probe)
            require(tool in enabled, f"{tool} absent from the edition-enabled profile")
            return {**normal, tool: enabled[tool]}
        except DriverError as error:
            raise DriverError(f"{tool} registry preflight: {error}") from error
        finally:
            if probe is not None:
                probe.close()


def probe_capabilities(lane, settings, config):
    try:
        import oracledb
    except ImportError as exc:
        raise DriverError("live W4 driver needs pinned python-oracledb 4.0.2") from exc
    require(oracledb.__version__ == "4.0.2", "python-oracledb version drift")
    password = admin_password(lane, settings)
    connection = oracledb.connect(user="system", password=password, dsn=settings["dsn"])
    try:
        cursor = connection.cursor()
        version = int(cursor.execute("SELECT VERSION FROM V$INSTANCE").fetchone()[0].split(".")[0])
        banner = cursor.execute("SELECT BANNER FROM V$VERSION WHERE ROWNUM=1").fetchone()[0]
        edition = "XE" if "Express Edition" in banner else "FREE" if "Free" in banner else "UNKNOWN"
        privileges = {row[0] for row in cursor.execute("SELECT PRIVILEGE FROM SESSION_PRIVS")}
        cloud_service = cursor.execute("SELECT SYS_CONTEXT('USERENV','CLOUD_SERVICE') FROM DUAL").fetchone()[0]
        observed = {f"version:{version}", f"edition:{edition}"}
        if version >= 23:
            try:
                cursor.execute("SELECT JSON_OBJECT('kind' VALUE 'w4' RETURNING JSON) FROM DUAL").fetchone()
                observed.add("feature:JSON_TYPE")
            except oracledb.DatabaseError:
                pass
            try:
                cursor.execute("SELECT VECTOR_DISTANCE(TO_VECTOR('[1,0,0]'),TO_VECTOR('[1,0,0]')) FROM DUAL").fetchone()
                observed.add("feature:VECTOR")
            except oracledb.DatabaseError:
                pass
        if cursor.execute("SELECT COUNT(*) FROM ALL_PROCEDURES WHERE OWNER='SYS' AND OBJECT_NAME='DBMS_RLS'").fetchone()[0]:
            observed.add("feature:VPD")
        for name in ("CREATE TABLE", "CREATE PROCEDURE", "CREATE TYPE"):
            if name in privileges:
                observed.add("priv:" + name.replace(" ", "_"))
        try:
            cursor.execute("SELECT COUNT(*) FROM V$SQL WHERE ROWNUM=1").fetchone()
            observed.add("priv:SELECT_V_SQL")
        except oracledb.DatabaseError:
            pass
        expected = config["lanes"][lane]
        require(version == expected["version"] and edition == expected["edition"],
                f"{lane}: declared/observed Oracle version or edition mismatch")
        declared_features = {"feature:" + feature for feature in expected["features"]}
        observed_features = {item for item in observed if item.startswith("feature:")}
        require(declared_features == observed_features,
                f"{lane}: declared/observed features differ: {sorted(declared_features ^ observed_features)}")
        declared_privileges = {"priv:" + privilege for privilege in expected["privileges"]}
        observed_privileges = {item for item in observed if item.startswith("priv:")}
        require(declared_privileges == observed_privileges,
                f"{lane}: declared/observed privileges differ: {sorted(declared_privileges ^ observed_privileges)}")
        require(expected["adb"] is False and cloud_service is None,
                "local W4 rig does not match observed cloud-service posture")
        return observed, connection, password
    except Exception:
        connection.close()
        raise


def db_rows(connection, sql):
    require(sql.lstrip().upper().startswith(("SELECT ", "WITH ")),
            "harness re-read must be SELECT/WITH")
    cursor = connection.cursor()
    rows = cursor.execute(sql).fetchall()
    return [[canonical_db_value(value) for value in row] for row in rows]


def vsql_marker_count(connection, marker):
    cursor = connection.cursor()
    return cursor.execute(
        "SELECT COUNT(*) FROM V$SQL WHERE INSTR(SQL_TEXT, :marker) > 0",
        {"marker": marker}).fetchone()[0]


def active_cancel_marker_count(connection, marker, blocked_on_row=False):
    # Parsing/caching SQL is not an admission barrier. Observe the marked
    # statement on an active Oracle session; a locked mutation must also be
    # waiting on the harness's row lock before cancellation is sent.
    sql = ("SELECT COUNT(*) FROM V$SESSION S JOIN V$SQL Q "
           "ON Q.SQL_ID = S.SQL_ID AND Q.CHILD_NUMBER = S.SQL_CHILD_NUMBER "
           "WHERE S.STATUS = 'ACTIVE' AND INSTR(Q.SQL_TEXT, :marker) > 0")
    if blocked_on_row:
        sql += " AND S.STATE = 'WAITING' AND S.EVENT = 'enq: TX - row lock contention'"
    return connection.cursor().execute(sql, {"marker": marker}).fetchone()[0]


def canonical_db_value(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, decimal.Decimal):
        return str(value)
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex().upper()
    if isinstance(value, array.array):
        return list(value)
    if hasattr(value, "read"):
        return canonical_db_value(value.read())
    raise DriverError(f"unsupported independent DB value type: {type(value).__name__}")


def apply_setup(connection, actions):
    for action in actions:
        require(isinstance(action, dict) and set(action) == {"sql"},
                "invalid setup action")
        require(not re.search(r"\b(?:DROP\s+USER|ALTER\s+USER)\b", action["sql"], re.I),
                "case setup cannot modify users")
        require(re.search(r"\b(?:W4O_|W4X_)W4[0-9]{4}[A-F0-9]{6}\b", action["sql"]) is not None,
                "case setup SQL must target a run-owned W4 schema")
        connection.cursor().execute(action["sql"])
        connection.commit()


def wait_for_setup_ready(settings, password, sql):
    """Wait for Oracle's post-DDL definition SCN using fresh-session reads."""
    import oracledb
    deadline = time.monotonic() + 20
    consecutive = 0
    while time.monotonic() < deadline:
        probe = oracledb.connect(user="system", password=password, dsn=settings["dsn"])
        try:
            cursor = probe.cursor()
            cursor.execute("SET TRANSACTION READ ONLY")
            cursor.execute(sql).fetchone()
            consecutive += 1
            if consecutive == 2:
                return
        except oracledb.DatabaseError as exc:
            if exc.args[0].code != 1466:
                raise
            consecutive = 0
        finally:
            probe.close()
        time.sleep(0.1)
    raise DriverError("post-DDL fresh-session readiness deadline expired")


def alias_target(rule):
    if not isinstance(rule, dict):
        return None
    description = rule.get("description")
    if not isinstance(description, str):
        return None
    match = re.search(
        r"\b(?:runtime\s+compatibility\s+|compatibility\s+|legacy\s+)?alias\s+for\s+`?([a-z][a-z0-9_]*)`?",
        description,
        re.IGNORECASE,
    )
    return match.group(1) if match else None


def schema_placeholder(rule, field="", lane=""):
    if not isinstance(rule, dict):
        return None
    if "const" in rule:
        return rule["const"]
    if isinstance(rule.get("enum"), list) and rule["enum"]:
        return rule["enum"][0]
    for arm in ("oneOf", "anyOf"):
        if isinstance(rule.get(arm), list) and rule[arm]:
            return schema_placeholder(rule[arm][0], field, lane)
    kind = rule.get("type")
    if isinstance(kind, list):
        kind = next((item for item in kind if item != "null"), kind[0])
    if kind == "string":
        field_name = field.lower()
        alias = alias_target(rule)
        if field_name == "sql_id":
            return "0000000000000"
        if field_name == "ddl":
            return "CREATE TABLE W4O_W40000ABCDEF (ID NUMBER)"
        if field_name == "source_code":
            return "CREATE OR REPLACE VIEW W4O_W40000ABCDEF AS SELECT 1 AS ID FROM dual"
        if field_name == "sql" and alias in {"ddl", "source_code"}:
            if alias == "ddl":
                return "CREATE TABLE W4O_W40000ABCDEF (ID NUMBER)"
            return "CREATE OR REPLACE VIEW W4O_W40000ABCDEF AS SELECT 1 AS ID FROM dual"
        if field_name == "sql":
            return "SELECT 1 FROM dual"
        if field_name in {"profile", "db"}:
            return lane
        if field_name in {"name", "table", "owner", "object_name"}:
            return "W4O_W40000ABCDEF"
        return "X"
    if kind in {"integer", "number"}:
        return max(1, rule.get("minimum", 1))
    if kind == "boolean":
        return False
    if kind == "array":
        return [schema_placeholder(rule.get("items", {}), field, lane)
                for _ in range(rule.get("minItems", 0))]
    if kind == "object":
        properties = rule.get("properties", {})
        return {name: schema_placeholder(properties.get(name, {}), name, lane)
                for name in rule.get("required", [])}
    return None


def duplicate_member_json(arguments, name, value):
    fields = [f"{json.dumps(key)}:{compact(item)}" for key, item in arguments.items()]
    fields.append(f"{json.dumps(name)}:{compact(value)}")
    if name not in arguments:
        fields.append(f"{json.dumps(name)}:{compact(value)}")
    return "{" + ",".join(fields) + "}"


def generic_contract_cases(descriptors, lane, baselines=None):
    baselines = baselines or {}
    for name, descriptor in descriptors.items():
        schema = descriptor.get("inputSchema", {})
        properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
        minimal = baselines.get(name)
        if minimal is not None:
            minimal = aliases.canonical_arguments(sys.modules[__name__], name, minimal, {name: {"argument_aliases": schema.get("x-deprecated-aliases", [])}})
        if minimal is None:
            minimal = schema_placeholder(schema, lane=lane)
        require(isinstance(minimal, dict), f"{name}: inputSchema is not an object")
        base = {"tool": name, "level": "READ_ONLY", "transports": ["stdio", "http"],
                "requires": [], "setup": [], "db_reread": [], "audit_expect": [],
                "on_unsupported": {"error_class": "INVALID_ARGUMENTS"}}
        unknown_args = {**minimal, "__w4_unknown_argument": True}
        unknown = dict(base, case_id=f"w4_contract_{name}_unknown_argument",
                       call={"arguments": unknown_args, "baseline_arguments": minimal},
                       expect={"error_class": "INVALID_ARGUMENTS"})
        yield unknown
        chosen = next(iter(minimal), next(iter(properties), "__w4_duplicate_member"))
        value = minimal.get(chosen, schema_placeholder(properties.get(chosen, {}), chosen, lane))
        raw = duplicate_member_json(minimal, chosen, value)
        yield dict(base, case_id=f"w4_contract_{name}_duplicate_member",
                   call={"arguments": minimal, "raw_arguments": raw,
                         "baseline_arguments": minimal},
                   expect={"error_class": "INVALID_ARGUMENTS"})
        for prop, rule in properties.items():
            if isinstance(rule, dict) and isinstance(rule.get("enum"), list):
                baseline = dict(minimal)
                canonical = alias_target(rule)
                if canonical and canonical != prop:
                    baseline.pop(canonical, None)
                baseline[prop] = rule["enum"][0]
                invalid = dict(baseline)
                invalid[prop] = "__w4_wrong_enum__"
                yield dict(base, case_id=f"w4_contract_{name}_{prop}_wrong_enum",
                           call={"arguments": invalid,
                                 "baseline_arguments": baseline},
                           expect={"error_class": "INVALID_ARGUMENTS"})


def audit_records(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def audit_record_matches(records, expected):
    """Match readable audit fields structurally; never search serialized blobs."""
    return any(all(record.get(key) == value for key, value in expected.items())
               for record in records)


def audit_records_since(records, starting_count):
    """Restrict a step's audit expectations to records appended by that step."""
    return records[starting_count:]


def verify_report_timeline(report, records):
    """Compare every rendered row to the real ledger, including sequence order."""
    require("## Timeline\n\n" in report, "audit report has no timeline")
    table = report.split("## Timeline\n\n", 1)[1].split("\n\n", 1)[0].splitlines()
    cells = lambda row: [cell.strip() for cell in re.split(r"(?<!\\)\|", row)[1:-1]]
    require(len(table) >= 2 and len(cells(table[0])) == len(cells(table[1])) == 10,
            "audit report timeline header/delimiter must have ten columns")
    rows = [cells(row) for row in table[2:]]
    require(len(rows) == len(records), "audit report omitted or added timeline records")
    for row, record in zip(rows, records):
        require(len(row) == 10, "audit report timeline row has wrong column count")
        for column, field in ((0, "seq"), (1, "timestamp"), (3, "tool"),
                              (4, "danger_level"), (5, "decision"), (6, "outcome")):
            require(row[column] == str(record[field]),
                    f"audit report seq {record['seq']}: {field} differs from ledger")
        require(row[7].startswith(record["sql_sha256"] + "; "),
                "audit report SQL hash differs from ledger")
        require(row[8] == str(record.get("rows_affected", "-")),
                "audit report row count differs from ledger")


def audit_report_timeline_selftest():
    # Structural parser proof only. Live rendering uses the real CLI above.
    record = {"seq": 1, "timestamp": "unix:1", "tool": "oracle_execute",
              "danger_level": "READ_WRITE", "decision": "ALLOWED",
              "outcome": "ROLLED_BACK", "sql_sha256": "sha256:test", "rows_affected": 1}
    header = "| Seq | Time | Subject | Tool | Level | Decision | Outcome | SQL | Rows | Failure |"
    delimiter = "| " + " | ".join(["---"] * 10) + " |"
    row = "| 1 | unix:1 | process:stdio | oracle_execute | READ_WRITE | ALLOWED | ROLLED_BACK | sha256:test; redacted | 1 | - |"
    report = "## Timeline\n\n" + "\n".join([header, delimiter, row]) + "\n\n"
    verify_report_timeline(report, [record])
    for invalid in (report.replace(delimiter, delimiter[:-6]),
                    report.replace("ROLLED_BACK", "SUCCEEDED"),
                    report.replace("| 1 | unix:1", "| 2 | unix:1"),
                    report.replace(row, "")):
        try:
            verify_report_timeline(invalid, [record])
        except DriverError:
            continue
        raise DriverError("audit report parser accepted a malformed or incorrect timeline")
    print(compact({"selftest": "audit_report_timeline_structure_and_values", "verdict": "pass"}))


def audit_verify(binary, path, env):
    if not path.exists():
        return False
    process = subprocess.run([str(binary), "--json", "audit", "verify", str(path)],
                             cwd=ROOT, env=env, text=True, capture_output=True, timeout=60)
    if process.returncode != 0:
        return False
    result = json.loads(process.stdout)
    return result.get("ok") is True and result.get("anchor", {}).get("status") in {"match", "behind"}


def parallel_http_call(client, case, barriers, worker_calls=None):
    workers = case["call"]["parallel"]
    sessions = [] if worker_calls else [client.new_session() for _ in workers]
    if case["level"] != "READ_ONLY":
        for session_id in sessions:
            preview = tool_payload(client.session_rpc(session_id, "tools/call", {
                "name": "oracle_set_session_level", "arguments": {"level": case["level"]}}))
            token = preview.get("structuredContent", {}).get("confirmation", {}).get("confirm")
            require(preview.get("isError") is not True and token,
                    "parallel client level preview failed")
            applied = tool_payload(client.session_rpc(session_id, "tools/call", {
                "name": "oracle_set_session_level",
                "arguments": {"level": case["level"], "execute": True, "confirm": token}}))
            require(applied.get("isError") is not True and
                    applied.get("structuredContent", {}).get("changed") is True,
                    "parallel client level apply failed")
    replies = [None] * len(workers)
    errors = []

    def invoke(index):
        try:
            barriers.wait(case["case_id"], len(workers))
            params = {"name": case["tool"], "arguments": workers[index]["arguments"]}
            if worker_calls is None:
                replies[index] = client.session_rpc(sessions[index], "tools/call", params)
            else:
                replies[index] = worker_calls[index]("tools/call", params)
        except Exception as exc:
            errors.append(f"worker {index}: {type(exc).__name__}: {exc}")

    threads = [threading.Thread(target=invoke, args=(index,)) for index in range(len(workers))]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + 45
    for thread in threads:
        thread.join(timeout=max(0, deadline - time.monotonic()))
    require(not any(thread.is_alive() for thread in threads), "parallel HTTP call deadline expired")
    require(not errors, f"parallel HTTP call failed: {errors}")
    for worker, reply in zip(workers, replies):
        verify_envelope(reply)
        verify_expect(worker["expect"], reply, ROOT / "tests/golden/w4")
        if case["tool"] == "oracle_explain_plan":
            explain_statement_id(reply)
            if "plan_contains" in worker:
                plan = compact(tool_payload(reply).get("structuredContent", {}).get("plan", []))
                require(worker["plan_contains"] in plan,
                        "parallel EXPLAIN returned the other statement's plan")
    if case["tool"] == "oracle_explain_plan":
        ids = [explain_statement_id(reply) for reply in replies]
        require(len(ids) == len(set(ids)), "parallel EXPLAIN requests reused a statement id")
    return {"jsonrpc": "2.0", "id": 0, "result": {"content": [], "isError": False,
            "structuredContent": {"parallel": [
                tool_payload(reply).get("structuredContent", {}) for reply in replies]}}}


def wait_cancel_barrier(connection, pipe_name, worker):
    """Wait for the fixture function's DBMS_PIPE signal, never a timing guess."""
    cursor = connection.cursor()
    for _ in range(20):
        status = cursor.var(int)
        cursor.execute(
            "BEGIN :status := DBMS_PIPE.RECEIVE_MESSAGE(:pipe_name, 1); END;",
            {"status": status, "pipe_name": pipe_name},
        )
        if status.getvalue() == 0:
            return
        if not worker.is_alive():
            return
    raise DriverError(f"DBMS_PIPE cancellation barrier {pipe_name} was not signalled before its deadline")


def session_busy_call(client, case, connection):
    """Keep the holder blocked on an independent row lock until the contender finishes."""
    busy = case["call"]["session_busy"]

    def confirmed(arguments):
        preview = tool_payload(client.rpc("tools/call", {
            "name": "oracle_preview_sql", "arguments": arguments}))
        token = ((preview.get("structuredContent") or {}).get("execute_confirmation") or {}).get("confirm")
        require(preview.get("isError") is not True and isinstance(token, str) and token,
                "issue50 preview did not issue an execute confirmation")
        return {"name": case["tool"], "arguments": {**arguments, "confirm": token}}

    holder_params = confirmed(case["call"]["arguments"])
    queued_params = confirmed(busy["queued_arguments"])
    stdio = isinstance(client, StdioClient)
    progress_token = "issue50-queue-" + secrets.token_hex(8)
    if stdio:
        queued_params["_meta"] = {"progressToken": progress_token}

    def queued_completed():
        return any(frame.get("method") == "notifications/progress"
                   and frame["params"].get("progressToken") == progress_token
                   and frame["params"].get("progress") == 1
                   for frame in client.notifications)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        connection.cursor().execute(busy["lock_sql"])
        try:
            holder = pool.submit(client.rpc, "tools/call", holder_params)
            deadline = time.monotonic() + 15
            while not active_cancel_marker_count(connection, busy["marker"], blocked_on_row=True):
                if holder.done():
                    result = tool_payload(holder.result()).get("structuredContent") or {}
                    raise DriverError("issue50 holder completed before reaching the fixture row lock: "
                                      + str(result.get("error_class", "no error class")))
                require(time.monotonic() < deadline, "issue50 holder did not reach the fixture row lock")
                time.sleep(0.05)
            if stdio:
                # Stdio emits replies in request order. Its terminal progress
                # notification is observable while the earlier holder is blocked.
                queued_id = client.send_request("tools/call", queued_params)
                with client.notifications_lock:
                    require(client.notifications_lock.wait_for(queued_completed, timeout=10),
                            "issue50 contender did not complete while the stdio holder was locked")
            else:
                queued = client.rpc("tools/call", queued_params)
            require(active_cancel_marker_count(connection, busy["marker"], blocked_on_row=True) > 0,
                    "issue50 holder left its row lock before the contender finished")
        finally:
            connection.rollback()
        held = holder.result(timeout=10)
    if stdio:
        queued = client.receive_reply(queued_id, "tools/call")
    verify_envelope(held)
    require(tool_payload(held).get("isError") is not True, "issue50 holder failed after row lock release")
    payload = tool_payload(queued)
    structured = payload.get("structuredContent", {})
    require(payload.get("isError") is True and structured.get("error_class") == "SESSION_BUSY",
            "same-session queued request did not return typed SESSION_BUSY: "
            + str(structured.get("error_class", "no error class")))
    require(isinstance(structured.get("retry_after_ms"), int) and structured["retry_after_ms"] > 0,
            "SESSION_BUSY retry_after_ms must be positive")
    require(isinstance(structured.get("queued_ms"), int) and structured["queued_ms"] > 0,
            "SESSION_BUSY queued_ms must record real mailbox wait")
    retried = client.rpc("tools/call", {
        "name": "oracle_query", "arguments": busy["retry_arguments"]})
    verify_envelope(retried)
    require(tool_payload(retried).get("isError") is not True,
            "issue50 retry after holder release did not succeed")
    return queued, {"queued": scrub(payload), "holder": scrub(tool_payload(held)),
                    "retry": scrub(tool_payload(retried))}


def cancelled_call(client, case, connection, marker_probe=vsql_marker_count):
    marker = case["call"]["cancel_marker"]
    require(marker_probe(connection, marker) == 0,
            "cancellation marker already present before call")
    request_id = client.next_id + 1
    result = {}
    notification_start = client.notification_count() if hasattr(client, "notification_count") else 0

    def invoke():
        try:
            params = {"name": case["tool"], "arguments": case["call"]["arguments"]}
            if "progress_token" in case["call"]:
                params["_meta"] = {"progressToken": case["call"]["progress_token"]}
            result["reply"] = client.rpc("tools/call", params)
        except Exception as exc:
            result["error"] = exc

    worker = threading.Thread(target=invoke, daemon=True)
    worker.start()
    barrier = case["call"].get("cancel_barrier")
    if barrier:
        wait_cancel_barrier(connection, barrier, worker)
        observed = True
    else:
        deadline = time.monotonic() + 20
        observed = False
        while time.monotonic() < deadline and worker.is_alive():
            if marker_probe(connection, marker) > 0:
                observed = True
                break
            time.sleep(0.05)
    if barrier and not worker.is_alive():
        if "error" in result:
            raise result["error"]
        raise DriverError("marked cancellation call completed before the DBMS_PIPE barrier: "
                          + compact(scrub(tool_payload(result.get("reply", {}))))[:400])
    if not observed:
        if worker.is_alive():
            client.notify("notifications/cancelled", {
                "requestId": request_id, "reason": "synthetic W4 cancellation timeout"})
            worker.join(timeout=45)
        require(not worker.is_alive(), "unobserved call did not settle after cancellation")
        raise DriverError("marked call finished or was not observed in V$SQL before cancellation")
    require(worker.is_alive(), "marked call completed before cancellation")
    client.notify("notifications/cancelled", {
        "requestId": request_id, "reason": "synthetic W4 cancellation"})
    worker.join(timeout=45)
    require(not worker.is_alive(), "cancelled call did not settle within deadline")
    if "error" in result:
        raise result["error"]
    require("reply" in result, "cancelled call produced no response")
    notifications = (client.notifications_since(notification_start)
                     if hasattr(client, "notifications_since") else [])
    if "progress_token" in case["call"]:
        token = case["call"]["progress_token"]
        require(any(frame.get("method") == "notifications/progress"
                    and frame.get("params", {}).get("progressToken") == token
                    for frame in notifications),
                "progressToken request received no in-flight progress notification")
        if hasattr(client, "last_response_frames"):
            progress_indices = [index for index, frame in enumerate(client.last_response_frames)
                                if frame.get("method") == "notifications/progress"
                                and frame.get("params", {}).get("progressToken") == token]
            reply_indices = [index for index, frame in enumerate(client.last_response_frames)
                             if "id" in frame]
            require(progress_indices and reply_indices and min(progress_indices) < max(reply_indices),
                    "HTTP progress notification was not emitted before completion")
    else:
        require(not any(frame.get("method") == "notifications/progress" for frame in notifications),
                "request without progressToken emitted a progress notification")
    if case["call"].get("reuse_after_cancel"):
        reuse = client.rpc("tools/call", {
            "name": "oracle_query", "arguments": {"sql": "SELECT 1 AS C FROM dual"}})
        verify_envelope(reuse)
        require(tool_payload(reuse).get("isError") is not True,
                "served session was not reusable after confirmed cancellation")
    client.last_cancel_observation = {
        "request_id": request_id,
        "barrier": barrier,
        "progress_notifications": scrub(notifications),
        "session_reused": bool(case["call"].get("reuse_after_cancel")),
    }
    return result["reply"]


def served_roundtrips(connection, evidence):
    """Read the pinned server session's counter on the independent fixture connection."""
    rows = connection.cursor().execute(
        "SELECT t.value FROM gv$sesstat t "
        "JOIN gv$statname n ON n.inst_id=t.inst_id AND n.statistic#=t.statistic# "
        "JOIN gv$session s ON s.inst_id=t.inst_id AND s.sid=t.sid "
        "JOIN gv$instance i ON i.inst_id=t.inst_id "
        "WHERE i.instance_name=:1 AND s.sid=:2 AND s.serial#=:3 AND s.username=:4 "
        "AND n.name='SQL*Net roundtrips to/from client'",
        (evidence["instance_name"], int(evidence["sid"]), int(evidence["serial_number"]),
         evidence["session_user"])).fetchall()
    require(len(rows) == 1 and type(rows[0][0]) is int and rows[0][0] >= 0,
            "could not measure the elevated Oracle session's round trips")
    return rows[0][0]


def completed_before_cancel_call(client, case, captures):
    """Issue cancellation only after the committed response was acknowledged."""
    request_id = client.next_id + 1
    reply = client.rpc("tools/call", {
        "name": case["tool"],
        "arguments": fill_captures(case["call"]["arguments"], captures),
    })
    verify_envelope(reply)
    require(tool_payload(reply).get("isError") is not True,
            "commit-race setup did not receive the committed result")
    client.notify("notifications/cancelled", {
        "requestId": request_id,
        "reason": "synthetic W4 cancellation after acknowledged commit",
    })
    client.last_cancel_observation = {
        "request_id": request_id,
        "after_completion": True,
        "session_reused": False,
    }
    return reply


def session_level(client):
    status = tool_payload(client.rpc("tools/call", {
        "name": "oracle_set_session_level", "arguments": {"action": "status"}}))
    require(status.get("isError") is not True, "session level status call refused")
    return status.get("structuredContent", {}).get("session", {}).get("current_level")


def run_steps(client, case, row, binary, audit_path, env, connection, lane=None):
    """Run a multi-step case's steps in order; every step is verified, none is skipped."""
    captures, observed = {}, []
    audit_scope_start = len(audit_records(audit_path))
    for index, step in enumerate(case["steps"]):
        if "external_scn_capture" in step:
            name = step["external_scn_capture"]
            require(isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,31}", name),
                    f"step {index}: external SCN capture needs a stable capture name")
            scn = connection.cursor().execute("SELECT CURRENT_SCN FROM V$DATABASE").fetchone()[0]
            require(type(scn) is int and scn > 0,
                    f"step {index}: V$DATABASE did not return a positive integer SCN")
            captures[name] = str(scn)
            observed.append({"step": index, "external_scn_capture": name})
        elif "tool" in step:
            audit_scope_start = len(audit_records(audit_path))
            phase = step.get("impact_probe_audit")
            if phase:
                phase_start = aliases.audit_offset(audit_path)
            with oauth_scope(client, step.get("oauth_scope")):
                reply = client.rpc("tools/call", {"name": step["tool"],
                                                   "arguments": fill_captures(step["arguments"], captures)})
            verify_envelope(reply)
            observed.append({"step": index, "tool": step["tool"], "actual": scrub(tool_payload(reply))})
            row["steps"] = observed
            if phase:
                verify_impact_probe_phase(phase, aliases.audit_since(audit_path, phase_start))
            try:
                verify_expect(step["expect"], reply, ROOT / "tests/golden/w4")
            except DriverError as exc:
                raise DriverError(f"step {index} ({step['tool']}): {exc}") from exc
            structured = tool_payload(reply).get("structuredContent", {})
            for name, pointer in step.get("capture", {}).items():
                captures[name] = json_pointer(structured, pointer)
        elif "db_reread" in step:
            observation = {"step": index}
            observed.append(observation)
            row["steps"] = observed
            verify_case_rereads(connection, {
                "case_id": f"{case['case_id']} step {index}", "db_reread": step["db_reread"]
            }, observation)
        elif "wait_grant_state" in step:
            # An event barrier on the server's own grant lifecycle; never a bare sleep.
            wanted = fill_captures(step["wait_grant_state"], captures)
            deadline = time.monotonic() + step["deadline_seconds"]
            polls = 0
            while True:
                status = tool_payload(client.rpc("tools/call", {
                    "name": "oracle_request_grant", "arguments": {"action": "status"}}))
                polls += 1
                require(status.get("isError") is not True, f"step {index}: grant status refused")
                if grant_state_reached(status.get("structuredContent", {}),
                                       wanted["scope_digest"], wanted["state"]):
                    break
                require(time.monotonic() < deadline,
                        f"step {index}: grant never reached {wanted['state']}")
                time.sleep(0.25)
            observed.append({"step": index, "wait_grant_state": wanted["state"], "status_polls": polls})
            row["steps"] = observed
        elif "grant_race" in step:
            require(lane is not None, f"step {index}: a grant race needs the live lane")
            row["steps"] = observed
            grant_relations.race(sys.modules[__name__], client, case, step, index, captures,
                                 connection, binary, env, lane, observed)
        elif "grant_battery" in step:
            # The battery records its observation in place, so a failing item stays in the JSONL row.
            row["steps"] = observed
            grant_relations.battery(sys.modules[__name__], client, case, step, index, captures,
                                    connection, audit_path, binary, env, observed)
        elif "tools_listed" in step:
            listed = list_tools(client)
            missing = [name for name in step["tools_listed"] if name not in listed]
            require(not missing, f"step {index}: tools/list lacks {missing}")
            observed.append({"step": index, "tools_listed": step["tools_listed"]})
        elif "fixture_ddl" in step:
            apply_setup(connection, step["fixture_ddl"])
            observed.append({"step": index, "fixture_ddl": len(step["fixture_ddl"])})
            row["steps"] = observed
        elif "kill_served_sessions" in step:
            require(lane is not None, f"step {index}: session kill needs the live lane")
            evidence = kill_served_sessions(connection, step["kill_served_sessions"], lane_killer(lane))
            observed.append({"step": index, "killed_sessions": len(evidence), "kill_evidence": evidence})
            row["steps"] = observed
        elif "wait_level" in step:
            audit_scope_start = len(audit_records(audit_path))
            deadline = time.monotonic() + step["deadline_seconds"]
            level = session_level(client)
            while level != step["wait_level"]:
                require(time.monotonic() < deadline,
                        f"step {index}: session stayed {level}, never reached {step['wait_level']}")
                time.sleep(0.5)
                level = session_level(client)
            observed.append({"step": index, "wait_level": level})
        elif "audit_report" in step:
            records = audit_records(audit_path)
            process = subprocess.run(
                [str(binary), "--json", "audit", "report", str(audit_path)],
                cwd=ROOT, env=env, text=True, capture_output=True, timeout=60)
            require(process.returncode == 0, f"step {index}: audit report CLI failed")
            payload = json.loads(process.stdout)
            require(payload.get("verification") == "verified",
                    f"step {index}: audit report chain was not verified")
            report = payload["report"]
            verify_report_timeline(report, records)
            observed.append({"step": index, "audit_record_count": len(records),
                             "report_digest": hashlib.sha256(report.encode()).hexdigest(),
                             "renderer": "audit report CLI", "timeline_verified": True})
            row["steps"] = observed
            missing = [item for item in step["audit_report"]["contains"] if item not in report]
            require(not missing, f"step {index}: audit report lacks {missing}")
        elif "audit_record" in step:
            records = audit_records_since(audit_records(audit_path), audit_scope_start)
            expected = step["audit_record"]
            require(audit_record_matches(records, expected),
                    f"step {index}: no audit record matches exact fields {expected}")
            observed.append({"step": index, "audit_record": expected})
        else:
            records = audit_records_since(audit_records(audit_path), audit_scope_start)
            for expected in step["audit_records"]:
                require(audit_record_matches(records, expected),
                        f"step {index}: no audit record matches exact fields {expected}")
            observed.append({"step": index, "audit_records": step["audit_records"]})
    row["steps"] = observed
    return captures


def verify_case_rereads(connection, case, row):
    actual_rows = []
    for reread in case["db_reread"]:
        require(set(reread) == {"sql", "rows"}, "db_reread needs sql and rows")
        actual_rows.append(db_rows(connection, reread["sql"]))
    if actual_rows:
        row["db_reread_actual"] = scrub(actual_rows)
    for reread, actual in zip(case["db_reread"], actual_rows):
        require(actual == reread["rows"],
                f"{case['case_id']}: independent DB re-read differed")


def confirm_killed_session(connection, user, sid, serial, timeout=10):
    deadline = time.monotonic() + timeout
    while True:
        rows = connection.cursor().execute(
            "SELECT USERNAME, STATUS FROM V$SESSION WHERE SID=:1 AND SERIAL#=:2",
            (sid, serial)).fetchall()
        if not rows:
            return "gone"
        require(len(rows) == 1 and rows[0][0] == user,
                "kill confirmation found a session outside the exact run owner")
        if rows[0][1] == "KILLED":
            return "killed"
        require(time.monotonic() < deadline,
                "target session is still live after the kill request")
        time.sleep(0.05)


def kill_served_sessions(connection, user, connect_killer):
    """Keep fault injection off the connection used for independent proof.

    ORA-00031 can close the killer connection. It is accepted only after a
    separate V$SESSION read proves this exact target killed or gone.
    """
    require(re.fullmatch(r"W4O_W4[0-9A-F]{10}", user),
            "session kill needs an exact synthetic W4 owner")
    sessions = connection.cursor().execute(
        "SELECT SID, SERIAL# FROM V$SESSION "
        "WHERE USERNAME=:1 AND TYPE='USER' AND STATUS <> 'KILLED' ORDER BY SID",
        (user,)).fetchall()
    require(sessions, "no exact run-owned served Oracle session found to kill")
    evidence = []
    for sid, serial in sessions:
        error_code = None
        with connect_killer() as killer:
            try:
                killer.cursor().execute(kill_session_sql(int(sid), int(serial)))
            except Exception as exc:
                error_code = getattr(exc.args[0], "code", None) if exc.args else None
                if error_code != 31:
                    raise
        evidence.append({"sid": int(sid), "serial": int(serial),
                         "kill_error_code": error_code,
                         "confirmed": confirm_killed_session(connection, user, sid, serial)})
    require(db_rows(connection, "SELECT 1 FROM DUAL") == [[1]],
            "independent verification connection did not survive session kills")
    return evidence


def lane_killer(lane):
    import oracledb
    settings = load_lane(HERE / "rig.toml", lane)
    return lambda: oracledb.connect(user="system", password=admin_password(lane, settings),
                                   dsn=settings["dsn"])


def killed_session_recovery_call(client, case, connection, descriptor, lane):
    """Kill only this W4 run's served session, then prove next-call re-lease.

    This case deliberately uses the disposable ``synthetic_owner`` profile so
    its SYSDBA-side kill can target only the exact run-owned session. That
    profile exposes the synthetic ``SELECT 1`` value, hence ``C: "1"`` is the
    expected result here; it does not relax the normal masked-profile contract
    (which remains covered by the issue-46 case).

    The first query establishes the pinned session. The next read observes the
    dead wire and obtains a replacement before executing its statement.
    """
    arguments = case["call"]["arguments"]
    first = client.rpc("tools/call", {"name": case["tool"], "arguments": arguments})
    verify_envelope(first, descriptor)
    require(tool_payload(first).get("isError") is not True,
            "baseline read failed before killed-session exercise")
    user = case["call"]["kill_served_session_user"]
    evidence = kill_served_sessions(connection, user, lane_killer(lane))
    recovered = client.rpc("tools/call", {"name": case["tool"], "arguments": arguments})
    verify_envelope(recovered, descriptor)
    require(tool_payload(recovered).get("isError") is not True,
            "the first read after a killed session did not transparently re-lease: "
            + compact(scrub(tool_payload(recovered)))[:400])
    return recovered, {"baseline": scrub(tool_payload(first)),
                       "killed_sessions": len(evidence), "kill_evidence": evidence,
                       "recovered": scrub(tool_payload(recovered))}


def killed_session_dml_call(client, case, connection, descriptor, lane):
    """Kill the exact disposable-owner wire before one governed DML attempt.

    This proves the mutation is not replayed: the attempt must surface a typed
    uncertain outcome, while the independent reread stays at the fixture value.
    """
    baseline = client.rpc("tools/call", {"name": "oracle_query",
                                          "arguments": {"sql": "SELECT 1 AS C FROM dual"}})
    verify_envelope(baseline, descriptor)
    require(tool_payload(baseline).get("isError") is not True,
            "baseline read failed before killed-session DML exercise")
    user = case["call"]["kill_served_session_dml_user"]
    evidence = kill_served_sessions(connection, user, lane_killer(lane))
    lost = client.rpc("tools/call", {"name": case["tool"], "arguments": case["call"]["arguments"]})
    verify_envelope(lost, descriptor)
    payload = tool_payload(lost)
    outcome = payload.get("structuredContent", {}).get("statement_outcome")
    require(payload.get("isError") is True and outcome == "protocol_unsynchronized"
            and "no statement was executed" in payload.get("structuredContent", {}).get("message", ""),
            "killed DML did not report its unexecuted protocol-unsynchronized preflight: "
            + compact(scrub({key: payload.get("structuredContent", {}).get(key)
                             for key in ("error_class", "statement_outcome", "message")})))
    # Check statement audits before transport teardown: a stdio launcher may
    # detach from a shared broker whose shutdown audit arrives later.
    return lost, {"baseline": scrub(tool_payload(baseline)), "killed_sessions": len(evidence),
                  "kill_evidence": evidence,
                  "loss": scrub(payload)}


@contextlib.contextmanager
def case_flashback_grant(case, lane, settings, owner, change_grant=set_flashback_grant):
    """Keep the positive SCN privilege inside its case, even when setup or execution fails.

    A failed revoke aborts the lane rather than letting another case inherit the grant.
    """
    if not case.get("flashback_grant_owner"):
        yield
        return
    try:
        change_grant(lane, settings, owner, True)
        yield
    finally:
        change_grant(lane, settings, owner, False)


def generated_sampler_sql_ids(connection, table):
    return {row[0] for row in connection.cursor().execute(
        "SELECT SQL_ID FROM V$SQL WHERE COMMAND_TYPE=3 AND INSTR(UPPER(SQL_TEXT), :1)>0",
        (table.upper(),)).fetchall()}


def verify_mask_audit_binding(reply, records, chain_verified):
    certificate = tool_payload(reply).get("structuredContent", {}).get("mask_certificate")
    require(chain_verified and isinstance(certificate, dict), "masked sampler needs a verified audit certificate")
    core = {key: value for key, value in certificate.items() if key != "audit_entry_hash"}
    matches = [record for record in records
               if record.get("tool") == "oracle_sample_rows" and record.get("outcome") == "SUCCEEDED"
               and record.get("entry_hash") == certificate.get("audit_entry_hash")
               and record.get("result_masking") == core]
    require(len(matches) == 1 and "W4_MASK_CANARY_" not in compact(reply),
            "masked response certificate is not bound to exactly one signed terminal audit")
    return {"audit_entry_hash": matches[0]["entry_hash"], "certificate_verified": True}


def argument_deprecation(alias, canonical="name"):
    return {"argument": alias, "canonical": canonical, "removal": "0.14.0",
            "note": f"`{alias}` is deprecated; use `{canonical}`. It will be removed in oraclemcp 0.14.0."}


def verify_name_alias_matrix(client, case):
    descriptors = list_tools(client)
    legacy = {"oracle_describe": {"table", "table_name"}, "oracle_describe_view": {"view_name"},
              "oracle_describe_index": {"index_name"}, "oracle_describe_trigger": {"trigger_name"},
              "oracle_get_ddl": {"object_name"}, "oracle_get_source": {"object_name"},
              "oracle_sample_rows": {"table", "table_name"}}
    calls = [step for step in case["steps"] if "tool" in step]
    require({step["tool"] for step in calls} == set(legacy) and len(calls) == 7,
            "common-name matrix must execute all seven distinct tools")
    observations = []
    for step in calls:
        tool = step["tool"]
        schema = descriptors[tool]["inputSchema"]
        properties = schema["properties"]
        aliases = sorted(legacy[tool])
        require("name" in properties and properties["name"].get("description")
                and not (set(aliases) & properties.keys()),
                f"{tool}: schema must advertise only the canonical name")
        declared = schema.get("x-deprecated-aliases", [])
        require(all(declared.count(argument_deprecation(alias)) == 1 for alias in aliases),
                f"{tool}: missing exact deprecated alias annotation")
        canonical = client.rpc("tools/call", {"name": tool, "arguments": step["arguments"]})
        expected = verify_expect({**step["expect"], "deprecations": []}, canonical,
                                 golden_root=ROOT / "tests/golden/w4")
        for alias in aliases:
            arguments = dict(step["arguments"])
            arguments[alias] = arguments.pop("name")
            reply = client.rpc("tools/call", {"name": tool, "arguments": arguments})
            actual = verify_expect({**step["expect"], "deprecations": [argument_deprecation(alias)]},
                                   reply, golden_root=ROOT / "tests/golden/w4")
            require(actual == expected, f"{tool}: {alias} result differs from canonical name")
            stem = f"w4_alias_arg_{tool.removeprefix('oracle_')}_{alias}"
            observations.append({"case_id": stem + "_equivalent", "tool": tool, "alias": alias,
                                 "expected": expected, "actual": actual, "verdict": "pass"})
            for value, suffix in ((step["arguments"]["name"], "equal"), ("W4_DIFFERENT", "different")):
                conflict = client.rpc("tools/call", {"name": tool,
                    "arguments": {**step["arguments"], alias: value}})
                refusal = verify_expect({"error_class": "INVALID_ARGUMENTS"}, conflict)
                require(all(key in refusal.get("message", "") for key in ("name", alias)),
                        f"{tool}: conflict must name both argument keys")
                observations.append({"case_id": stem + "_conflict_" + suffix, "tool": tool,
                    "alias": alias, "expected": "INVALID_ARGUMENTS", "actual": refusal, "verdict": "pass"})
        if len(aliases) > 1:
            arguments = {key: value for key, value in step["arguments"].items() if key != "name"}
            arguments.update({alias: step["arguments"]["name"] for alias in aliases})
            conflict = client.rpc("tools/call", {"name": tool, "arguments": arguments})
            refusal = verify_expect({"error_class": "INVALID_ARGUMENTS"}, conflict)
            require(all(alias in refusal.get("message", "") for alias in aliases),
                    f"{tool}: conflict must name both aliases")
            observations.append({"case_id": f"w4_alias_arg_{tool.removeprefix('oracle_')}_two_aliases_conflict",
                "tool": tool, "alias": aliases, "expected": "INVALID_ARGUMENTS", "actual": refusal, "verdict": "pass"})
    return observations


def verify_zero_timeout_startup(exit_code, stdout, stderr):
    require(exit_code == 2 and "profiles.w4_zero.call_timeout_seconds" in stderr
            and "minimum 1" in stderr and '"jsonrpc"' not in stdout,
            f"zero-timeout startup needs exit2 and the typed minimum error: {exit_code}, {stderr[:240]}")


def zero_timeout_startup_probe(binary, env):
    config = Path(env["ORACLEMCP_CONFIG"]).parent / "timeout-zero.toml"
    config.write_text('''[[profiles]]
name = "w4_zero"
connect_string = "localhost:1523/FREEPDB1"
call_timeout_seconds = 0
''')
    child = subprocess.run([str(binary), "serve", "--profile", "w4_zero", "--allow-no-auth"],
                           env={**env, "ORACLEMCP_CONFIG": str(config)}, input="",
                           capture_output=True, text=True, timeout=10)
    verify_zero_timeout_startup(child.returncode, child.stdout, child.stderr)
    return {"exit_code": child.returncode, "field": "profiles.w4_zero.call_timeout_seconds",
            "minimum_seconds": 1, "verdict": "pass"}


def verify_preview_rate_refusal(reply):
    verify_expect({"error_class": "RATE_LIMITED"}, reply)
    value = tool_payload(reply)["structuredContent"]
    retry = value.get("retry_after_ms")
    require(type(retry) is int and 0 < retry <= 2000,
            "rate refusal needs a positive default-rate retry hint of at most 2 seconds")
    require(value.get("statement_outcome") == "not_started"
            and not value.get("confirmation") and not value.get("execute_confirmation"),
            "rate refusal must prove not_started and mint no confirmation")
    return retry


def preview_rate_probe(client, binary, env, transport, lane):
    """Live protocol burst on fresh lanes, after actual native reads.

    The in-process dispatcher spy separately proves zero connection calls on
    refusal. This leg proves the served quota and independent sibling lane.
    """
    profile = lane + "_owner_rw"
    config = tomllib.loads(Path(env["ORACLEMCP_CONFIG"]).read_text())
    fixture = next(item for item in config["profiles"] if item["name"] == profile)
    require("preview_rate_per_minute" not in fixture,
            "rate fixture must exercise the default, not an explicit override")
    owned_clients = []
    owned_http_sessions = []
    try:
        def fresh_lane():
            if transport == "http":
                session = client.new_session()
                owned_http_sessions.append(session)
                def rpc(method, params):
                    return client.session_rpc(session, method, params)
                switched = tool_payload(rpc("tools/call", {"name": "oracle_switch_profile",
                    "arguments": {"profile": profile}}))
                require(switched.get("isError") is not True, "rate fixture profile switch failed")
            else:
                fresh = StdioClient(binary, profile, env)
                owned_clients.append(fresh)
                initialize(fresh)
                rpc = fresh.rpc
            reply = rpc("tools/call", {"name": "oracle_query", "arguments": {
                "sql": "SELECT 731 AS PROBE_VALUE FROM SYS.DUAL", "max_rows": 1}})
            verify_expect({"rows": [{"PROBE_VALUE": "731"}]}, reply)
            return rpc

        primary = fresh_lane()
        sibling = fresh_lane()
        call = {"name": "oracle_set_session_level",
                "arguments": {"level": "READ_WRITE", "ttl_seconds": 60}}
        started = time.monotonic()
        for _ in range(30):
            reply = tool_payload(primary("tools/call", call))
            require(reply.get("isError") is not True
                    and isinstance(reply.get("structuredContent", {}).get("confirmation", {}).get("confirm"), str),
                    "one of the first 30 previews failed or silently dropped its token")
        refused = primary("tools/call", call)
        elapsed = time.monotonic() - started
        require(elapsed < 2, "30-preview burst crossed the 2-second refill interval")
        retry = verify_preview_rate_refusal(refused)
        other = tool_payload(sibling("tools/call", call))
        require(other.get("isError") is not True
                and isinstance(other.get("structuredContent", {}).get("confirmation", {}).get("confirm"), str),
                "exhausting one preview lane affected its sibling")
        # The primary remains exhausted after the sibling call; no lane
        # replacement or reconnect may silently refill its bucket.
        repeated = primary("tools/call", call)
        require(time.monotonic() - started < 2,
                "sibling check crossed the default refill interval")
        verify_preview_rate_refusal(repeated)
        return refused, {"accepted": 30, "refused_request": 31,
            "retry_after_ms": retry, "burst_seconds": elapsed,
            "native_reads": 2, "sibling_allowed": True,
            "same_server_http_sessions": transport == "http", "reconnected_during_burst": False}
    finally:
        in_flight = sys.exc_info()[1] is not None
        for fresh in reversed(owned_clients):
            try:
                retire_client(fresh)
            except DriverError:
                # Keep the probe's own failure; this case is already red.
                if not in_flight:
                    raise
        for session in reversed(owned_http_sessions):
            status, _, _ = client._request("DELETE", "/mcp", None, session_id=session)
            require(status in {200, 202, 204}, "rate fixture HTTP session cleanup failed")


def preview_rate_selftest():
    value = {"error_class": "RATE_LIMITED", "retry_after_ms": 2000,
             "statement_outcome": "not_started"}
    def reply(fields):
        return {"jsonrpc": "2.0", "id": 1, "result": {"isError": True,
            "structuredContent": fields, "content": [{"type": "text", "text": compact(fields)}]}}
    require(verify_preview_rate_refusal(reply(value)) == 2000, "valid rate refusal rejected")
    for changed in ({**value, "error_class": "TRANSIENT"},
                    {**value, "retry_after_ms": 0}, {**value, "retry_after_ms": None},
                    {**value, "retry_after_ms": True}, {**value, "retry_after_ms": 2001},
                    {**value, "statement_outcome": "committed"},
                    {**value, "confirmation": {"confirm": "unexpected"}}):
        try:
            verify_preview_rate_refusal(reply(changed))
        except DriverError:
            continue
        raise DriverError("rate verifier accepted a missing hint, different refusal or minted token")
    with tempfile.TemporaryDirectory() as work:
        config_path = Path(work) / "profiles.toml"
        write_lab_config(config_path, "free23", "localhost:1523/FREEPDB1", 19387,
                         owner="W4O_W41234ABCDEF", cross="W4X_W41234ABCDEF")
        profiles = tomllib.loads(config_path.read_text())["profiles"]
        rate = next(item for item in profiles if item["name"] == "free23_owner_rw")
        require("preview_rate_per_minute" not in rate and rate["username"] == "W4O_W41234ABCDEF",
                "rate case needs the run-owned account and its default preview quota")
        others = [item for item in profiles if item["name"] != "free23_owner_rw"]
        require(len(others) == len(profiles) - 1 >= 10 and all(
                    item.get("preview_rate_per_minute") == W4_LAB_PREVIEW_RATE_PER_MINUTE > 30
                    for item in others),
                "every other lab profile needs the explicit raised preview budget")
    print(compact({"selftest": "preview_rate_default_fixture_and_typed_refusal", "verdict": "pass"}))


def verify_timeout_budget(reply, elapsed, query_observed):
    verify_expect({"error_class": "TIMEOUT"}, reply)
    require(query_observed, "independent Oracle observer never saw the exact admitted long read")
    require(1 <= elapsed <= 10, f"two-second profile response outside 1–10s bound: {elapsed:.3f}s")


def active_long_read_sessions(connection, owner, sql):
    return connection.cursor().execute(
        "SELECT COUNT(*) FROM V$SESSION S JOIN V$SQL Q ON Q.SQL_ID=S.SQL_ID "
        "AND Q.CHILD_NUMBER=S.SQL_CHILD_NUMBER WHERE S.USERNAME=:1 "
        "AND S.STATUS='ACTIVE' AND Q.COMMAND_TYPE=3 AND INSTR(Q.SQL_TEXT,:2)>0",
        (owner, sql)).fetchone()[0]


def long_read_owner(sql):
    identity = re.search(r"\b(?:FROM|JOIN) (W4O_W4[0-9]{4}[A-F0-9]{6})\.T_PARENT_", sql)
    require(identity is not None, "timeout query must use its exact run-owned fixture")
    return identity[1]


def calibrate_long_read(case, lane, env, observer):
    """Prove a lower bound, then cancel the independent calibration connection.

    This is not an MCP timeout proof; the actual two-second request follows it.
    """
    import oracledb
    sql = case["call"]["arguments"]["sql"]
    owner = long_read_owner(sql)
    settings = load_lane(HERE / "rig.toml", lane)
    connection = oracledb.connect(user=owner, password=env["W4_OWNER_PASSWORD"], dsn=settings["dsn"])
    connection.call_timeout = 0
    result, done = {}, threading.Event()
    def request():
        try:
            result["rows"] = connection.cursor().execute(sql).fetchall()
        except Exception as exc:
            result["error"] = exc
        finally:
            done.set()
    worker = threading.Thread(target=request, daemon=True)
    start = time.monotonic()
    worker.start()
    observed_seconds = None
    try:
        admission_deadline = start + 5
        while active_long_read_sessions(observer, owner, sql) == 0:
            require(not done.is_set() and time.monotonic() < admission_deadline,
                    "calibration SQL did not enter active Oracle execution within5s")
            done.wait(timeout=0.05)
        start = time.monotonic()
        deadline = start + 31
        while time.monotonic() < deadline:
            require(not done.wait(timeout=min(0.1, max(0, deadline-time.monotonic()))),
                    "calibration finished before proving a greater-than-30s lower bound")
        observed_seconds = time.monotonic() - start
        require(not done.is_set() and active_long_read_sessions(observer, owner, sql) > 0,
                "exact calibration SQL was not still active after31s")
    finally:
        connection.cancel()
        worker.join(timeout=10)
        require(done.is_set(), "calibration did not stop after bounded observer cancellation")
        connection.close()
    return {"sql_sha256": hashlib.sha256(sql.encode()).hexdigest(),
            "sql_shape_sha256": sha256(scrub(sql)), "call_timeout_ms": 0,
            "still_active_after_seconds": observed_seconds,
            "completion_time_measured": False, "cancel_requested_after_lower_bound": True}


def timeout_budget_call(client, case, connection):
    sql = case["call"]["arguments"]["sql"]
    owner = long_read_owner(sql)
    require(active_long_read_sessions(connection, owner, sql) == 0,
            "exact long read was already active before the timeout call")
    result, done = {}, threading.Event()
    def request():
        start = time.monotonic()
        try:
            result["reply"] = client.rpc("tools/call", {"name": case["tool"],
                                                        "arguments": case["call"]["arguments"]})
        except Exception as exc:
            result["error"] = exc
        finally:
            result["elapsed"] = time.monotonic() - start
            done.set()
    worker = threading.Thread(target=request, daemon=True)
    deadline = time.monotonic() + 12
    worker.start()
    observed = False
    while not done.is_set() and time.monotonic() < deadline:
        if active_long_read_sessions(connection, owner, sql) > 0:
            observed = True
            break
        time.sleep(0.05)
    worker.join(timeout=max(0, deadline - time.monotonic()))
    require(done.is_set(), "two-second request did not finish within the 12s harness deadline")
    if "error" in result:
        raise result["error"]
    return result["reply"], {"call_timeout_seconds": 2, "oracle_query_observed": observed,
        "elapsed_seconds": result["elapsed"], "response_bound_seconds": [1, 10]}


def timeout_session_probe(client, profile, observer, owner):
    args = {"sql": "SELECT SYS_CONTEXT('USERENV','SID') AS SID FROM dual"}
    reply = client.rpc("tools/call", {"name": "oracle_query", "arguments": args})
    payload = tool_payload(reply)
    explicit_switch = False
    if payload.get("isError") is True:
        error = payload.get("structuredContent", {})
        require(error.get("error_class") == "CONNECTION_FAILED" and "quarantin" in error.get("message", "").lower(),
                "post-timeout read must succeed or explicitly refuse a quarantined session: " + compact(error))
        switched = client.rpc("tools/call", {"name": "oracle_switch_profile", "arguments": {"profile": profile}})
        require(tool_payload(switched).get("isError") is not True, "quarantined session could not be replaced")
        explicit_switch = True
        reply = client.rpc("tools/call", {"name": "oracle_query", "arguments": args})
    require(tool_payload(reply).get("isError") is not True, "post-timeout session did not recover a short read")
    rows = tool_payload(reply).get("structuredContent", {}).get("rows", [])
    require(len(rows) == 1 and str(rows[0].get("SID", "")).isdigit(), "short read did not return a real session ID")
    sid = int(rows[0]["SID"])
    identity = observer.cursor().execute(
        "SELECT SERIAL# FROM V$SESSION WHERE SID=:1 AND USERNAME=:2", (sid, owner)).fetchall()
    require(len(identity) == 1, "short-read session identity was not independently confirmed")
    return {"sid": sid, "serial": int(identity[0][0]), "explicit_profile_switch": explicit_switch}


def active_exact_read_count(connection, sql):
    # The native adapter annotates and paginates the sent SQL. Match the entire
    # caller SELECT inside that execution envelope, rather than a preparation
    # statement which happens to carry the same marker.
    return connection.cursor().execute(
        "SELECT COUNT(*) FROM V$SESSION S JOIN V$SQL Q ON Q.SQL_ID=S.SQL_ID "
        "AND Q.CHILD_NUMBER=S.SQL_CHILD_NUMBER WHERE S.STATUS='ACTIVE' "
        "AND Q.COMMAND_TYPE=3 AND INSTR(Q.SQL_TEXT,:sql)>0 "
        "AND REGEXP_LIKE(Q.SQL_TEXT,' OFFSET 0 ROWS FETCH NEXT [0-9]+ ROWS ONLY$')",
        {"sql": sql.strip().rstrip(";")}).fetchone()[0]


def queued_read_call(client, case, connection):
    """Two raw-wire reads share one session; the second must expire before execution."""
    queued = case["call"]["queued_read"]
    checkpoint = client.rpc("tools/call", {"name": "oracle_checkpoint", "arguments": {"name": "W4_QUEUE_PROOF"}})
    require(tool_payload(checkpoint).get("isError") is not True, "could not pin queued-read workspace")
    require(vsql_marker_count(connection, queued["expired_marker"]) == 0,
            "queued statement marker already exists")
    hold_id = client.allocate_id()
    hold = {"jsonrpc": "2.0", "id": hold_id, "method": "tools/call",
            "params": {"name": "oracle_query", "arguments": case["call"]["arguments"]}}
    queue_id = client.allocate_id()
    request = {"jsonrpc": "2.0", "id": queue_id, "method": "tools/call",
               "params": {"name": "oracle_query", "arguments": queued["arguments"]}}
    replies, worker = {}, None
    def http_hold():
        try:
            status, _, body = client._request("POST", "/mcp", compact(hold).encode())
            require(status in {200, 500}, f"held HTTP read returned unexpected status {status}")
            replies[hold_id] = client.decode_body(body)
            replies["holder_http_status"] = status
        except Exception as exc:
            replies["error"] = exc
    def receive_stdio(wanted, seconds):
        deadline = time.monotonic() + seconds
        while wanted not in replies:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "queued-read stdio response deadline expired")
            try:
                line = client.lines.get(timeout=remaining)
            except queue.Empty as exc:
                raise DriverError("queued-read stdio response deadline expired") from exc
            require(line is not None, "stdio closed during queued-read proof")
            frame = json.loads(line)
            if "id" in frame:
                require(frame["id"] in {hold_id, queue_id} and frame["id"] not in replies,
                        "queued-read received an unexpected or duplicate response")
                replies[frame["id"]] = frame
            elif "method" in frame:
                with client.notifications_lock:
                    client.notifications.append(frame)
    if isinstance(client, StdioClient):
        client.process.stdin.write(compact(hold) + "\n")
        client.process.stdin.flush()
    else:
        worker = threading.Thread(target=http_hold, daemon=True)
        worker.start()
    queued_response, queued_ms, holder_active_at_expiry = None, None, False
    try:
        deadline = time.monotonic() + 15
        while active_exact_read_count(connection, case["call"]["arguments"]["sql"]) == 0:
            require(time.monotonic() < deadline and hold_id not in replies and "error" not in replies,
                    "holder did not reach an active Oracle statement")
            time.sleep(0.05)
        started = time.monotonic()
        if isinstance(client, StdioClient):
            client.process.stdin.write(compact(request) + "\n")
            client.process.stdin.flush()
            # Stdio preserves request response order. Let the one-second queued
            # budget expire while A is active, then cancel A so its terminal
            # response can precede B without holding B behind a long query.
            status = connection.cursor().var(int)
            connection.cursor().execute(
                "BEGIN :status := DBMS_PIPE.RECEIVE_MESSAGE(:pipe_name, 2); END;",
                {"status": status, "pipe_name": "W4QUEUE_" + secrets.token_hex(8)})
            require(status.getvalue() == 1, "queue expiry barrier was unexpectedly signalled")
            holder_active_at_expiry = active_exact_read_count(connection, case["call"]["arguments"]["sql"]) > 0
            require(holder_active_at_expiry, "holder ended before queued budget expiry")
            client.notify("notifications/cancelled", {"requestId": hold_id, "reason": "synthetic queue release"})
            receive_stdio(queue_id, 5)
            queued_response = replies[queue_id]
        else:
            status, _, body = client._request("POST", "/mcp", compact(request).encode())
            require(status == 429, "queued HTTP read did not return Retry-After disposition")
            queued_response = client.decode_body(body)
        queued_ms = round((time.monotonic() - started) * 1000)
        client.last_queued_read = {"queued_ms": queued_ms, "response": scrub(tool_payload(queued_response))}
        require(tool_payload(queued_response).get("isError") is True,
                "queued read unexpectedly executed: " + compact(scrub(tool_payload(queued_response)))[:500])
        verify_expect({"error_class": "SESSION_BUSY"}, queued_response)
        message = tool_payload(queued_response)["structuredContent"].get("message", "").lower()
        require("busy" in message and "budget" in message and queued_ms < 5000,
                "queued read did not expire within its budget while the holder remained active")
        if not isinstance(client, StdioClient):
            holder_active_at_expiry = active_exact_read_count(connection, case["call"]["arguments"]["sql"]) > 0
        require(holder_active_at_expiry, "held SELECT was no longer active when the queued budget expired")
        structured = tool_payload(queued_response)["structuredContent"]
        require(isinstance(structured.get("queued_ms"), int) and structured["queued_ms"] > 0
                and isinstance(structured.get("retry_after_ms"), int) and structured["retry_after_ms"] > 0,
                "SESSION_BUSY must report the actual mailbox wait and retry budget")
        require(vsql_marker_count(connection, queued["expired_marker"]) == 0,
                "expired queued read reached Oracle")
    finally:
        try:
            client.notify("notifications/cancelled", {"requestId": hold_id, "reason": "synthetic W4 holder cleanup"})
            if isinstance(client, StdioClient):
                receive_stdio(hold_id, 30)
            else:
                worker.join(timeout=30)
                require(not worker.is_alive(), "queued-read holder did not settle after cancellation")
                if "error" in replies:
                    raise replies["error"]
            client.last_queued_read = {"queued_ms": queued_ms, "response": scrub(tool_payload(queued_response)) if queued_response else None, "holder": scrub(tool_payload(replies[hold_id]))}
            verify_expect({"error_class": "REQUEST_CANCELLED"}, replies[hold_id])
        finally:
            # Cancellation can quarantine the wire. Closing the served session releases
            # its workspace; the lane restarts it before the next case.
            client.close()
    return queued_response, {"queued_ms": queued_ms, "holder": scrub(tool_payload(replies[hold_id])),
                             "expired_statement_sql_ids": 0, "holder_active_at_queue_expiry": holder_active_at_expiry}


def run_doctor_manifest_case(binary, lane, transport):
    """Run the existing real CLI scenario; this is separate from MCP discovery."""
    started = time.monotonic()
    command = [sys.executable, str(ROOT / "scripts/e2e/doctor_online_connect_phase.py"),
               "--binary", str(binary), "--lane", lane]
    process = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=300)
    observations = [json.loads(line) for line in process.stdout.splitlines() if line.strip()]
    valid = doctor_phase_observations_valid(process.returncode, observations)
    return {"case_id": "rel012_i56_connect_phase", "test_id": "w4_doctor_online_connect_phase",
            "tool": "doctor --online --verbose", "level": "READ_ONLY", "lane": lane,
            "transport": transport, "expected": {"connect_phases": ["AuthTtc", "Tcp", "Wallet"]},
            "actual": observations, "verdict": "pass" if valid else "fail",
            "runner_exit": process.returncode, "runner_stderr": scrub(process.stderr[-500:]),
            "duration_ms": round((time.monotonic() - started) * 1000)}


def doctor_phase_observations_valid(exit_code, observations):
    return (exit_code == 0 and len(observations) == 3
             and {item.get("expected_phase") for item in observations} == {"AuthTtc", "Tcp", "Wallet"}
             and all(item.get("actual_phase") == item.get("expected_phase")
                     and item.get("canary_leak") is False for item in observations))


def run_case(client, case, transport, lane, capabilities, connection, barriers,
             binary, audit_path, env, descriptor=None, timeout_calibrations=None):
    start = time.monotonic()
    supported = set(case["requires"]) <= capabilities
    expected = expected_for_case(case, capabilities)
    input_value = {"tool": case["tool"], "arguments": case["call"]["arguments"]}
    input_value["profile_variant"] = case.get("profile_variant", "masked")
    if "alias_proof" in case:
        input_value["alias_proof"] = {k: v for k, v in case["alias_proof"].items() if k != "index"}
    if case.get("runtime_preview_rate_probe"):
        input_value["runtime_preview_rate_probe"] = True
    if "raw_arguments" in case["call"]:
        input_value["raw_arguments"] = case["call"]["raw_arguments"]
    if case["call"].get("retry"):
        input_value["retry"] = True
    if "repeat_count" in case["call"]:
        repeat_count = case["call"]["repeat_count"]
        require(type(repeat_count) is int and 2 <= repeat_count <= 20,
                "repeat_count must be a bounded integer in 2..20")
        input_value["repeat_count"] = repeat_count
    if case["call"].get("mutation"):
        input_value["mutation"] = True
    if "parallel" in case["call"]:
        input_value["parallel"] = case["call"]["parallel"]
    if "baseline_arguments" in case["call"]:
        input_value["baseline_arguments"] = case["call"]["baseline_arguments"]
    if "vsql_absent_marker" in case["call"]:
        input_value["vsql_absent_marker"] = case["call"]["vsql_absent_marker"]
    if "cancel_marker" in case["call"]:
        input_value["cancel_marker"] = case["call"]["cancel_marker"]
    for field in ("cancel_barrier", "progress_token", "reuse_after_cancel", "cancel_audit", "lock_sql",
                  "cancel_mutation_audit",
                  "cancel_after_completion"):
        if field in case["call"]:
            input_value[field] = case["call"][field]
    if "steps" in case:
        input_value["steps"] = case["steps"]
    row = {"case_id": case["case_id"], "test_id": case.get("test_id", case["case_id"]),
           "tool": case["tool"], "level": case["level"], "lane": lane,
           "transport": transport, "input_sha256": sha256(input_value),
           "expected": scrub(expected), "actual": None, "verdict": "fail", "duration_ms": 0}
    if "retention_probe" in case:
        row["retention_probe"] = scrub(case["retention_probe"])
    try:
        if "alias_proof" in case:
            return aliases.run_proof(sys.modules[__name__], client, case, row, transport, lane, capabilities, connection, barriers, binary, audit_path, env, list_tools(client))
        if case.get("setup_phase", "before_call") == "before_call":
            apply_setup(connection, case["setup"])
            if "setup_ready_sql" in case:
                # A read-only transaction older than the new definitions fails with
                # ORA-01466; wait until fresh sessions read them, as before_server does.
                wait_for_setup_ready({"dsn": connection.dsn}, env["W4_DB_PASSWORD"], case["setup_ready_sql"])
        plsql.prepare_case(sys.modules[__name__], client, case, row, connection)
        input_value["arguments"] = case["call"]["arguments"]
        row["input_sha256"] = sha256(input_value)
        if "baseline_arguments" in case["call"]:
            baseline = client.rpc("tools/call", {
                "name": case["tool"], "arguments": case["call"]["baseline_arguments"]})
            verify_envelope(baseline, descriptor)
            baseline_payload = tool_payload(baseline)
            row["baseline"] = scrub(baseline_payload)
            baseline_class = baseline_payload.get("structuredContent", {}).get("error_class")
            require(not (baseline_payload.get("isError") is True and baseline_class == "INVALID_ARGUMENTS"),
                    "contract baseline unproven: itself refused as INVALID_ARGUMENTS")
        marker = case["call"].get("vsql_absent_marker")
        if marker and supported:
            require(vsql_marker_count(connection, marker) == 0,
                    "V$SQL marker already present before refusal test")
        sampler_before = (generated_sampler_sql_ids(connection, case["call"]["arguments"]["table"])
                          if case["call"].get("generated_sampler_absent") and supported else None)
        if case.get("name_alias_matrix") and supported:
            row["name_alias_matrix"] = verify_name_alias_matrix(client, case)
        before = len(audit_records(audit_path))
        check_roundtrips = case["call"].get("zero_db_roundtrips") and supported
        if check_roundtrips:
            # The level change recorded the pinned Oracle session. Measure it
            # from the observer so sampling itself never increments its counter.
            level = next((r for r in reversed(audit_records(audit_path)[:before])
                          if r["tool"] == "oracle_set_session_level" and r["outcome"] == "SUCCEEDED"), None)
            require(level and level.get("db_evidence"), "missing pinned session identity from elevation")
            served = level["db_evidence"]
            before_preview = served_roundtrips(connection, served)
        impact_before = impact.observe(case, connection) if supported else None
        with impact.same_ddl_second(case, connection):
            captures = (run_steps(client, case, row, binary, audit_path, env, connection, lane)
                        if "steps" in case else {})
            if supported and case["case_id"].startswith("w4_impact_token_"):
                impact.between_preview_and_apply(sys.modules[__name__], connection, case, row)
        if check_roundtrips:
            preview_records = audit_records(audit_path)[before:]
            require(len(preview_records) == 1 and preview_records[0]["subject"] == level["subject"]
                    and deep_subset(case["audit_expect"][0], preview_records[0]),
                    "the elevated caller must have the expected preview refusal")
            before_apply = served_roundtrips(connection, served)
            require(before_apply > before_preview, "preview did not exercise the measured Oracle session")
        phase = case["call"].get("impact_probe_audit")
        if phase:
            phase_start = aliases.audit_offset(audit_path)
        if case.get("runtime_preview_rate_probe") and supported:
            reply, row["preview_rate"] = preview_rate_probe(client, binary, env, transport, lane)
        elif case.get("runtime_timeout_probe") and supported:
            row["timeout_zero_startup"] = zero_timeout_startup_probe(binary, env)
            if timeout_calibrations is None:
                timeout_calibrations = {}
            if lane not in timeout_calibrations:
                timeout_calibrations[lane] = calibrate_long_read(case, lane, env, connection)
            row["long_read_calibration"] = timeout_calibrations[lane]
            require(row["long_read_calibration"]["sql_shape_sha256"]
                    == sha256(scrub(case["call"]["arguments"]["sql"])),
                    "long-read calibration does not match this exact query shape")
            owner = long_read_owner(case["call"]["arguments"]["sql"])
            before_session = timeout_session_probe(client, lane + "_owner_short", connection, owner)
            reply, row["timeout_budget"] = timeout_budget_call(client, case, connection)
            row["actual"] = scrub(tool_payload(reply))
            verify_timeout_budget(reply, row["timeout_budget"]["elapsed_seconds"],
                                  row["timeout_budget"]["oracle_query_observed"])
            row["timeout_budget"]["verdict"] = "pass"
            after_session = timeout_session_probe(client, lane + "_owner_short", connection, owner)
            require((before_session["sid"], before_session["serial"])
                    != (after_session["sid"], after_session["serial"]),
                    "whole-request timeout must retire the uncertain session before recovery")
            row["timeout_session"] = {"before": before_session, "after": after_session,
                "disposition": "retired_and_replaced", "short_read_succeeded": True}
        elif "kill_served_session_user" in case["call"] and supported:
            reply, recovery_actual = killed_session_recovery_call(client, case, connection, descriptor, lane)
            row["killed_session_recovery"] = recovery_actual
        elif "kill_served_session_dml_user" in case["call"] and supported:
            reply, recovery_actual = killed_session_dml_call(client, case, connection, descriptor, lane)
            row["killed_session_recovery"] = recovery_actual
        elif "cancel_marker" in case["call"] and supported:
            lock_sql = case["call"].get("lock_sql")
            if lock_sql:
                connection.cursor().execute(lock_sql)
            try:
                reply = cancelled_call(client, case, connection,
                                       marker_probe=lambda conn, marker: active_cancel_marker_count(
                                           conn, marker, blocked_on_row=bool(lock_sql)))
            finally:
                if lock_sql:
                    connection.rollback()
            row["cancel_observation"] = client.last_cancel_observation
            row["cancel_observation"]["db_admission_barrier"] = (
                "active_row_lock" if lock_sql else "active_statement")
        elif case["call"].get("cancel_after_completion") and supported:
            reply = completed_before_cancel_call(client, case, captures)
            row["cancel_observation"] = client.last_cancel_observation
        elif "queued_read" in case["call"] and supported:
            reply, row["queued_read"] = queued_read_call(client, case, connection)
        elif "session_busy" in case["call"] and supported:
            reply, busy_actual = session_busy_call(client, case, connection)
            row["session_busy"] = busy_actual
        elif "conditional_ddl" in case and case["conditional_ddl"]["scenario"] != "pre23_refusal":
            reply = impact.conditional_ddl_apply(sys.modules[__name__], client, case, row, connection)
        elif case["case_id"] == "w4_impact_cost_interleaved_ids" and supported:
            reply = impact.interleaved_plans(sys.modules[__name__], client, case, transport, lane, binary, env)
        elif "parallel" in case["call"] and supported:
            require(transport == "http", "parallel case requires HTTP transport")
            reply = parallel_http_call(client, case, barriers)
        else:
            with oauth_scope(client, case["call"].get("oauth_scope")):
                reply = client.rpc("tools/call", {"name": case["tool"],
                                                   "arguments": fill_captures(case["call"]["arguments"],
                                                                              captures)},
                                   raw_arguments=case["call"].get("raw_arguments"))
        if check_roundtrips:
            delta = served_roundtrips(connection, served) - before_apply
            row["served_db_roundtrips"] = delta
            require(delta == 0, f"grantless source apply changed the pinned Oracle round-trip counter by {delta}")
        if phase:
            denial = None
            # Alias scenarios clear audit_expect and verify audit separately.
            if case["audit_expect"] and case["audit_expect"][0]["tool"] == "scn_capability_probe":
                denial = audit_records(audit_path)[before]
            verify_impact_probe_phase(phase, aliases.audit_since(audit_path, phase_start), denial)
        row["actual"] = scrub(tool_payload(reply))
        verify_envelope(reply, None if "parallel" in case["call"] else descriptor)
        if (case["tool"] == "oracle_explain_plan" and "parallel" not in case["call"]
                and tool_payload(reply).get("isError") is not True):
            explain_statement_id(reply)
            structured = tool_payload(reply).get("structuredContent", {})
            plan = compact(structured.get("plan", []))
            require(structured.get("plan"), "EXPLAIN returned no plan rows")
            if "plan_contains" in case:
                require(case["plan_contains"] in plan,
                        "EXPLAIN plan did not contain the requested statement's object")
        row["actual"] = scrub(tool_payload(reply))
        if supported and not case["call"].get("retry"):
            verify_case_rereads(connection, case, row)
        awr_context = None
        if expected.get("awr_timeline_exact"):
            arguments = fill_captures(case["call"]["arguments"], captures)
            awr_context = (connection, arguments["sql_id"], arguments["max_points"])
        verify_expect(expected, plsql.golden_reply(sys.modules[__name__], case, reply),
                      ROOT / "tests/golden/w4", awr_context)
        plsql.verify_case(sys.modules[__name__], case, reply, row, connection)
        if case.get("catalog_rows_positive") and supported:
            verify_positive_catalog_rows(reply)
        if "row_contains" in case:
            verify_row_contains(reply, case["row_contains"])
        if "finding_row_contains" in case:
            verify_finding_row_contains(reply, case["finding_row_contains"])
        if marker and supported:
            require(vsql_marker_count(connection, marker) == 0,
                    "refused SQL marker reached V$SQL")
        if case["call"].get("retry"):
            repeated = client.rpc("tools/call", {"name": case["tool"],
                                                 "arguments": case["call"]["arguments"]},
                                  raw_arguments=case["call"].get("raw_arguments"))
            verify_envelope(repeated, descriptor)
            row["actual"] = {"first": row["actual"], "retry": scrub(tool_payload(repeated))}
            verify_expect(case["call"].get("retry_expect", expected), repeated,
                          ROOT / "tests/golden/w4")
            if supported:
                verify_case_rereads(connection, case, row)
        if "repeat_count" in case["call"]:
            replies = [reply]
            for _ in range(case["call"]["repeat_count"] - 1):
                repeated = client.rpc("tools/call", {"name": case["tool"],
                                                       "arguments": case["call"]["arguments"]})
                verify_envelope(repeated, descriptor)
                verify_expect(case["call"].get("repeat_expect", expected), repeated,
                              ROOT / "tests/golden/w4")
                replies.append(repeated)
            row["actual"] = {"repeat_count": len(replies),
                             "last": scrub(tool_payload(replies[-1]))}
            if case["call"].get("scn_cache_expect"):
                records = audit_records(audit_path)[before:]
                probes = [record for record in records
                          if record.get("tool") == "scn_capability_probe"]
                require(len(probes) == 1 and probes[0].get("outcome") == "FAILED",
                        "no-grant SCN cache case needs exactly one degraded probe audit")
                reads = [record for record in records
                         if record.get("tool") == "oracle_query" and record.get("outcome") == "SUCCEEDED"]
                require(len(reads) == len(replies)
                        and all(record.get("verdict_certificate", {}).get("observed_scn") is None
                                for record in reads),
                        "no-grant SCN cache needs null observed_scn on every audited read")
                row["scn_cache"] = {"observed_scn_null_reads": len(reads),
                                    "degraded_probe_audits": len(probes)}
        if "kill_served_session_user" in case["call"] and supported:
            records = audit_records(audit_path)[before:]
            reads = [record for record in records if record.get("tool") == "oracle_query"]
            recycled = [record for record in records if record.get("tool") == "lane_lifecycle"
                        and record.get("cancel", {}).get("reason") == "session_recycle"]
            require([(record.get("decision"), record.get("outcome")) for record in reads]
                    == [("ALLOWED", "PENDING"), ("ALLOWED", "SUCCEEDED")] * 2
                    and len(recycled) == 1 and recycled[0].get("outcome") == "UNKNOWN_DISCARDED"
                    and not any(record.get("tool") == "oracle_execute" for record in records)
                    and audit_verify(binary, audit_path, env),
                    "idle recycle needs two exact read audit pairs, one recycle, and no mutation")
            row["killed_session_recovery"]["recycle_audit_records"] = len(recycled)
        if case["call"].get("cancel_audit"):
            records = audit_records(audit_path)[before:]
            cancelled = [record for record in records
                         if record.get("tool") == case["tool"]
                         and record.get("outcome") == "FAILED"
                         and record.get("failure", {}).get("ora_code") == 1013]
            require(len(cancelled) == 1,
                    "cancelled query needs exactly one terminal FAILED ORA-01013 audit record")
            row["cancel_audit"] = {"terminal_outcome": cancelled[0]["outcome"],
                                   "ora_code": cancelled[0]["failure"]["ora_code"]}
        if case["call"].get("cancel_mutation_audit"):
            structured = tool_payload(reply)["structuredContent"]
            writes = [record for record in audit_records(audit_path)[before:]
                      if record.get("tool") == case["tool"]]
            require(len(writes) == 2 and writes[0].get("decision") == "ALLOWED"
                    and writes[0].get("outcome") == "PENDING",
                    "cancelled mutation needs exactly one pending audit before its terminal audit")
            terminal = writes[1].get("outcome")
            expected_response = ({"error_class": "REQUEST_CANCELLED",
                                  "cancel_outcome": "cancel_confirmed",
                                  "statement_outcome": "rolled_back"}
                                 if terminal == "ROLLED_BACK" else
                                 {"error_class": "CONNECTION_FAILED",
                                  "cancel_outcome": "outcome_unknown",
                                  "statement_outcome": "protocol_unsynchronized"})
            require(terminal in {"ROLLED_BACK", "UNKNOWN_DISCARDED"}
                    and deep_subset(expected_response, structured),
                    "cancelled mutation response does not match its proved terminal outcome")
            require([(record.get("decision"), record.get("outcome")) for record in writes]
                    == [("ALLOWED", "PENDING"), ("ALLOWED", terminal)],
                    "cancelled mutation needs one pending audit and one terminal no-retry audit")
            row["cancel_mutation_audit"] = {"terminal_outcome": terminal,
                                             "write_attempts": len(writes)}
        if "session_busy" in case["call"] and supported:
            busy_audits = [record for record in audit_records(audit_path)[before:]
                           if record.get("tool") == "session_busy"]
            require(len(busy_audits) == 1
                    and busy_audits[0].get("decision") == "BLOCKED"
                    and busy_audits[0].get("outcome") == "FAILED",
                    "SESSION_BUSY must append exactly one blocked audit record")
            row["session_busy_audit"] = {"count": len(busy_audits)}
        if sampler_before is not None:
            sampler_after = generated_sampler_sql_ids(connection, case["call"]["arguments"]["table"])
            require(sampler_after == sampler_before, "refused sampler introduced a generated SQL_ID")
            row["generated_sampler_sql_ids"] = {"before": sorted(sampler_before), "after": sorted(sampler_after)}
        if case.get("mask_certificate_audit") and supported:
            row["mask_certificate_audit"] = verify_mask_audit_binding(
                reply, audit_records(audit_path)[before:], audit_verify(binary, audit_path, env))
        if "queued_read" in case["call"] and supported:
            records = audit_records(audit_path)[before:]
            expired_hash = "sha256:" + hashlib.sha256(case["call"]["queued_read"]["arguments"]["sql"].encode()).hexdigest()
            require(not any(record.get("sql_sha256") == expired_hash for record in records),
                    "expired read appended a statement execution audit")
            busy = [record for record in records if record.get("tool") == "session_busy"]
            require(len(busy) == 1 and busy[0].get("decision") == "BLOCKED"
                    and busy[0].get("outcome") == "FAILED", "queued read needs one exact blocked audit")
            row["queued_read"]["blocked_audits"] = len(busy)
        if case["audit_expect"]:
            everything = audit_records(audit_path)
            records = everything[before:]
            # A grant battery verified its own slice item by item; its exact records stand in the expectation.
            expected_audit = grant_relations.with_battery_records(
                case["audit_expect"], everything, before,
                [step["audit_range"] for step in row.get("steps", []) if "grant_battery" in step],
                case.get("audit_optional_prefix"))
            session_scn_denial = next((record for record in reversed(everything[:before])
                                       if record.get("tool") == "scn_capability_probe"), None)
            verified = audit_verify(binary, audit_path, env)
            row["audit"] = scrub(records)
            row["audit_verified"] = verified
            records = verify_audit(expected_audit, records, verified, case.get("audit_optional_prefix"),
                                   session_scn_denial)
            if case.get("view_proof_audit"):
                row["view_proof_audit"] = verify_view_proof_audit(
                    connection, case["view_proof_audit"], records)
            if case["case_id"] == "w4_set_session_level_ttl_expiry_returns_readonly":
                row["ttl_refusal_audit"] = verify_level_expiry_audit(case, reply, records, verified)
            if "kill_served_session_dml_user" in case["call"] and supported:
                row["killed_dml_audit"] = {
                    "records": [{key: record[key] for key in
                                 ("tool", "decision", "outcome", "failure", "cancel") if key in record}
                                for record in records],
                    "mutation_execution_records": sum(record.get("tool") == case["tool"]
                                                      for record in records),
                    "scn_probe_records": sum(record.get("tool") == "scn_capability_probe"
                                             for record in records)}
        if case.get("audit_zero_executions"):
            records = audit_records(audit_path)[before:]
            require(not any(record.get("decision") == "ALLOWED" or record.get("outcome") == "SUCCEEDED"
                            for record in records),
                    "FGA refusal produced an allowed or succeeded audit record")
            row["audit_zero_executions"] = True
        if supported and case["case_id"] == "w4_impact_bind_redaction_canary":
            impact.verify_redaction(sys.modules[__name__], case, audit_records(audit_path)[before:],
                                    binary, env, audit_path)
        if supported and case["case_id"] == "w4_impact_bind_dictionary_attack_fails":
            impact.verify_independent_bind_key(sys.modules[__name__], case, row, client, binary, env, lane)
        if supported and (impact_before is not None or case["case_id"].startswith(impact.GOLDEN_PREFIX)):
            records = audit_records(audit_path)[before:] if impact_before and "marker" in impact_before else []
            impact.verify(case, row, connection, impact_before, records)
        row["verdict"] = "pass"
    except Exception as exc:
        if "queued_read" in case["call"] and hasattr(client, "last_queued_read"):
            row["queued_read"] = client.last_queued_read
        row["verification_failure"] = {"class": type(exc).__name__, "detail": str(exc)[:240]}
    finally:
        try:
            if case.get("cleanup"):
                apply_setup(connection, case["cleanup"])
            if case.get("cleanup_reread"):
                cleanup_row = {}
                verify_case_rereads(connection,
                                    {"case_id": case["case_id"], "db_reread": case["cleanup_reread"]},
                                    cleanup_row)
                row["cleanup_reread_actual"] = cleanup_row["db_reread_actual"]
        except Exception as exc:
            row["verdict"] = "fail"
            row["cleanup_failure"] = {"class": type(exc).__name__, "detail": str(exc)[:240]}
    row["duration_ms"] = round((time.monotonic() - start) * 1000)
    return row


HTTP_AUTH_CHECKS = (
    ("missing_bearer", False, None, 401, None),
    ("bad_signature", True, "bad", 401, "invalid_token"),
    ("expired_bearer", True, "expired", 401, "invalid_token"),
    ("missing_scope", True, "unscoped", 403, "insufficient_scope"),
    ("valid_bearer", True, "valid", 200, None),
)


def run_http_auth_family(client, lane):
    frame = compact({"jsonrpc": "2.0", "id": 900000, "method": "tools/list"}).encode()
    tokens = {"bad": client.token() + "x", "expired": client.token(expires_in=-10),
              "unscoped": client.token(scope=""), "valid": client.token()}
    rows = []
    for name, auth, token_kind, expected_status, expected_error in HTTP_AUTH_CHECKS:
        token = tokens.get(token_kind)
        started = time.monotonic()
        row = {"case_id": "w4_http_auth_" + name, "test_id": "w4_http_auth_" + name,
               "tool": "http_auth", "level": "READ_ONLY", "lane": lane, "transport": "http",
               "input_sha256": sha256({"case": name, "frame": "tools/list"}),
               "expected": {"http_status": expected_status, "auth_error": expected_error},
               "actual": None, "verdict": "fail", "duration_ms": 0}
        try:
            status, headers, body = client._request("POST", "/mcp", frame, auth=auth, token=token)
            challenge = headers.get("www-authenticate", "")
            actual_error = re.search(r'error="([a-z_]+)"', challenge)
            row["actual"] = {"http_status": status,
                             "auth_error": actual_error.group(1) if actual_error else None}
            require(status == expected_status, f"auth {name}: HTTP {status}, expected {expected_status}")
            require(row["actual"]["auth_error"] == expected_error,
                    f"auth {name}: wrong WWW-Authenticate class")
            if status == 200:
                require(isinstance(HttpClient.decode_body(body).get("result", {}).get("tools"), list),
                        "valid bearer did not expose tools/list")
            else:
                require(token is None or token not in challenge,
                        "auth challenge echoed bearer token")
            row["verdict"] = "pass"
        except Exception as exc:
            row["verification_failure"] = {"class": type(exc).__name__, "detail": str(exc)[:240]}
        row["duration_ms"] = round((time.monotonic() - started) * 1000)
        rows.append(row)
    return rows


def run_http_parallel_discovery(client, lane, barriers):
    started = time.monotonic()
    row = {"case_id": "w4_http_parallel_tools_list", "test_id": "w4_http_parallel_tools_list",
           "tool": "tools/list", "level": "READ_ONLY", "lane": lane, "transport": "http",
           "input_sha256": sha256({"method": "tools/list", "clients": 2}),
           "expected": {"distinct_sessions": True, "same_registry": True},
           "actual": None, "verdict": "fail", "duration_ms": 0}
    try:
        sessions = [client.new_session(), client.new_session()]
        require(sessions[0] != sessions[1], "parallel clients reused one session id")
        replies = [None, None]
        errors = []

        def discover(index):
            try:
                barriers.wait("w4-http-parallel-discovery", 2)
                replies[index] = client.session_rpc(sessions[index], "tools/list")
            except Exception as exc:
                errors.append(f"client {index}: {type(exc).__name__}")

        threads = [threading.Thread(target=discover, args=(index,)) for index in range(2)]
        for thread in threads:
            thread.start()
        deadline = time.monotonic() + 30
        for thread in threads:
            thread.join(timeout=max(0, deadline - time.monotonic()))
        require(not any(thread.is_alive() for thread in threads) and not errors,
                f"parallel discovery failed: {errors}")
        names = [{tool["name"] for tool in reply["result"]["tools"]} for reply in replies]
        row["actual"] = {"distinct_sessions": True, "same_registry": bool(names[0] and names[0] == names[1]),
                         "registry_count": len(names[0])}
        require(row["actual"]["same_registry"], "parallel clients saw different tool registries")
        row["verdict"] = "pass"
    except Exception as exc:
        row["verification_failure"] = {"class": type(exc).__name__, "detail": str(exc)[:240]}
    row["duration_ms"] = round((time.monotonic() - started) * 1000)
    return row


def run_malformed_frame(client, lane, transport):
    started = time.monotonic()
    row = {"case_id": "w4_error_malformed_frame", "test_id": "w4_error_malformed_frame",
           "tool": "JSON-RPC", "level": "READ_ONLY", "lane": lane,
           "transport": transport, "input_sha256": sha256({"malformed_frame": True}),
           "expected": {"jsonrpc_error_code": -32700, "server_recovered": True},
           "actual": None, "verdict": "fail", "duration_ms": 0}
    try:
        reply = client.malformed_frame()
        verify_envelope(reply)
        error = reply.get("error")
        require(isinstance(error, dict) and error.get("code") == -32700,
                "malformed frame did not yield JSON-RPC parse error")
        recovered = bool(list_tools(client))
        row["actual"] = {"jsonrpc_error_code": error["code"],
                         "server_recovered": recovered}
        require(recovered, "server did not recover after malformed frame")
        row["verdict"] = "pass"
    except Exception as exc:
        row["verification_failure"] = {"class": type(exc).__name__, "detail": str(exc)[:240]}
    row["duration_ms"] = round((time.monotonic() - started) * 1000)
    return row


def run_restart_recovery(client, binary, lane, env, transport, port, secret,
                         audience, descriptors):
    started = time.monotonic()
    row = {"case_id": "w4_error_server_kill_restart",
           "test_id": "w4_error_server_kill_restart", "tool": "tools/list",
           "level": "ADMIN", "lane": lane, "transport": transport,
           "input_sha256": sha256({"fault": "kill_restart", "transport": transport}),
           "expected": {"registry_recovered": True}, "actual": None,
           "verdict": "fail", "duration_ms": 0}
    replacement = None
    try:
        client.process.kill()
        client.process.wait(timeout=10)
        replacement = (StdioClient(binary, lane, env) if transport == "stdio"
                       else HttpClient(binary, lane, env, port, secret, audience))
        initialize(replacement)
        elevate(replacement, "ADMIN")
        current = list_tools(replacement)
        recovered = set(current) == set(descriptors)
        row["actual"] = {"registry_recovered": recovered,
                         "registry_count": len(current)}
        require(recovered, "registry changed after server kill and restart")
        row["verdict"] = "pass"
    except Exception as exc:
        row["verification_failure"] = {"class": type(exc).__name__, "detail": str(exc)[:240]}
    row["duration_ms"] = round((time.monotonic() - started) * 1000)
    return row, replacement


def manifest_required(lane, transport, capabilities):
    command = [sys.executable, str(MANIFEST), "--required-ids", "--lane", lane,
               "--transport", transport]
    for value in sorted(capabilities):
        command.extend(["--capability", value])
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=30)
    require(result.returncode == 0, f"manifest required-ids failed: {result.stderr.strip()[-240:]}")
    return set(result.stdout.splitlines())


def map_live_manifest_case_ids(results, release_cases, required_ids):
    case_id_by_test_id = {
        case["test_id"]: case["case_id"]
        for case in release_cases
        if case.get("reproducible") == "live"
    }
    bindings = {(case["case_id"], case["test_id"]) for case in load_cases()
                if "test_id" in case}
    # An explicit release case owns its canonical identity. Keep supplementary
    # legacy scenarios distinct rather than manufacturing duplicate proof rows.
    existing = {(row["case_id"], row.get("lane"), row.get("transport"))
                for row in results["cases"]}
    changed = False
    for row in results["cases"]:
        manifest_case_id = case_id_by_test_id.get(row.get("test_id"))
        identity = (manifest_case_id, row.get("lane"), row.get("transport"))
        if (manifest_case_id in required_ids and identity not in existing
                and row.get("case_id") != manifest_case_id
                and (row.get("case_id") == row.get("test_id")
                     or (row.get("case_id"), row.get("test_id")) in bindings)):
            row["case_id"] = manifest_case_id
            existing.add(identity)
            changed = True
    return changed


def verify_manifest_schedule(family_cases, release_cases, required, transport):
    """Check scheduling before Oracle work; passing rows are still checked afterwards."""
    by_test = {case["test_id"]: case["case_id"] for case in release_cases
               if case.get("reproducible") == "live"}
    scheduled = {by_test.get(case.get("test_id", case["case_id"]), case["case_id"])
                 for case in family_cases if transport in case["transports"]}
    scheduled.add("rel012_i56_connect_phase")  # Executed by the real doctor CLI runner.
    missing = sorted(required - scheduled)
    require(not missing, f"unscheduled release manifest case on {transport}: {', '.join(missing)}")


def enforce_manifest(results_path, lane, transport, capabilities):
    required = manifest_required(lane, transport, capabilities)
    results = json.loads(results_path.read_text())
    release_cases = json.loads(RELEASE_MANIFEST.read_text())
    if map_live_manifest_case_ids(results, release_cases, required):
        results_path.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
    present = {row["case_id"] for row in results["cases"]
               if row["transport"] == transport and row["verdict"] == "pass"}
    missing = sorted(required - present)
    require(not missing, f"missing or red release manifest case on {transport}: {', '.join(missing)}")
    command = [sys.executable, str(MANIFEST), "--check-results", str(results_path),
               "--lane", lane, "--transport", transport]
    for value in sorted(capabilities):
        command.extend(["--capability", value])
    result = subprocess.run(command, cwd=ROOT, text=True, capture_output=True, timeout=30)
    require(result.returncode == 0, f"manifest check-results failed: {result.stderr.strip()[-240:]}")


def manifest_enforcement_integration():
    required = manifest_required("free23", "stdio", {"version:23"})
    require(required, "manifest integration has no required live cases")
    missing = sorted(required)[0]
    path = ROOT / "target/e2e/w4/selftest/missing-one-manifest-case.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"cases": [
        {"case_id": case_id, "transport": "stdio", "verdict": "pass"}
        for case_id in sorted(required - {missing})],
        "cargo_test_logs": []}, sort_keys=True) + "\n")
    try:
        enforce_manifest(path, "free23", "stdio", {"version:23"})
    except DriverError as exc:
        require(missing in str(exc),
                "missing manifest failure did not name the single omitted case")
        print(compact({"integration": "manifest_enforcement_integration",
                       "missing_case": missing, "verdict": "rejected"}))
    else:
        raise DriverError("manifest integration accepted one omitted required case")


def summary_table(rows):
    table = collections.defaultdict(lambda: collections.defaultdict(lambda: {"pass": 0, "fail": 0, "skip": 0}))
    for row in rows:
        table[row["tool"]][row["transport"]][row["verdict"]] += 1
    return {tool: dict(transports) for tool, transports in sorted(table.items())}


def verify_awr_skip_evidence(reason):
    code = reason["code"]
    if code == "AWR_LICENSE_NOT_ATTESTED":
        require(reason.get("diagnostics_pack_licensed") is False,
                "AWR attestation skip needs the actual absent licence attestation")
    elif code == "AWR_PACK_NOT_ENABLED":
        require(reason.get("pack_setting") == "NONE",
                "AWR pack skip needs the actual disabled server setting")
    elif code == "AWR_CATALOG_UNAVAILABLE":
        require(reason.get("catalog") in {"V$PARAMETER", "DBA_HIST_SNAPSHOT", "DBA_HIST_SQLSTAT"}
                and reason.get("external_error", "").startswith(("ORA-00942", "ORA-01031")),
                "AWR catalog skip needs an actual absence/privilege error")
    else:
        require(reason.get("pack_setting") in {"DIAGNOSTIC", "DIAGNOSTIC+TUNING"},
                "AWR history skip needs an enabled server pack setting")
        snapshots = reason.get("snapshot_count")
        history = reason.get("sql_history_count")
        require(type(snapshots) is int and snapshots >= 0,
                "AWR history skip needs an actual snapshot count")
        if code == "AWR_NO_SNAPSHOTS":
            require(snapshots == 0, "AWR no-snapshot skip requires zero real snapshots")
        elif code == "AWR_NO_SQL_HISTORY":
            require(snapshots > 0 and type(history) is int and history == 0,
                    "AWR empty SQL history skip requires snapshots and zero SQL rows")
        elif code == "AWR_TOP_SQL_HAS_NO_PLAN_HISTORY":
            require(snapshots > 0 and type(history) is int and history > 0
                    and re.fullmatch(r"[a-z0-9]{13}", reason.get("sql_id", ""))
                    and type(reason.get("plan_point_count")) is int
                    and reason["plan_point_count"] == 0,
                    "AWR plan-history skip needs an actual top SQL ID and zero matching points")
        else:
            raise DriverError("unknown AWR environment skip")


def probe_awr_environment(connection, *, diagnostics_pack_licensed=False):
    """Observe prerequisites without enabling packs or creating licensed snapshots."""
    if diagnostics_pack_licensed is not True:
        raise EnvironmentSkip({
            "code": "AWR_LICENSE_NOT_ATTESTED", "diagnostics_pack_licensed": False,
            "message": "--diagnostics-pack-licensed was not supplied; no AWR history probe or licensed tool call was run"})
    cursor = connection.cursor()
    evidence = {}
    catalog = "V$PARAMETER"
    def absent(code, message):
        reason = {"code": code, "message": message, **evidence}
        verify_awr_skip_evidence(reason)
        raise EnvironmentSkip(reason)
    try:
        row = cursor.execute(
            "SELECT value FROM v$parameter WHERE name = 'control_management_pack_access'").fetchone()
        require(row and row[0] in {"NONE", "DIAGNOSTIC", "DIAGNOSTIC+TUNING"},
                "AWR pack probe did not report a recognized server setting")
        evidence["pack_setting"] = row[0]
        if row[0] == "NONE":
            absent("AWR_PACK_NOT_ENABLED", "server control_management_pack_access=NONE; AWR is not enabled")
        catalog = "DBA_HIST_SNAPSHOT"
        snapshots = cursor.execute("SELECT COUNT(*) FROM DBA_HIST_SNAPSHOT").fetchone()[0]
        require(type(snapshots) is int and snapshots >= 0, "invalid AWR snapshot count")
        evidence["snapshot_count"] = snapshots
        if snapshots == 0:
            absent("AWR_NO_SNAPSHOTS", "DBA_HIST_SNAPSHOT contains 0 rows; the positive AWR case has no captured snapshot interval")
        catalog = "DBA_HIST_SQLSTAT"
        history = cursor.execute("SELECT COUNT(*) FROM DBA_HIST_SQLSTAT").fetchone()[0]
        require(type(history) is int and history >= 0, "invalid AWR SQL history count")
        evidence["sql_history_count"] = history
        if history == 0:
            absent("AWR_NO_SQL_HISTORY", "AWR snapshots exist but DBA_HIST_SQLSTAT contains 0 rows; no historical SQL ID can be captured")
        # Match the positive case's elapsed-time top_sql selection, then its
        # timeline's snapshot join. AWR need not capture every cursor in a plan interval.
        row = cursor.execute(
            "SELECT sql_id FROM (SELECT sql_id, SUM(elapsed_time_delta) AS elapsed_time "
            "FROM DBA_HIST_SQLSTAT GROUP BY sql_id ORDER BY elapsed_time DESC NULLS LAST) "
            "WHERE ROWNUM <= 1").fetchone()
        require(row and isinstance(row[0], str) and re.fullmatch(r"[a-z0-9]{13}", row[0]),
                "AWR top SQL probe did not report a valid SQL ID")
        evidence["sql_id"] = row[0]
        points = cursor.execute(
            "SELECT COUNT(*) FROM DBA_HIST_SQLSTAT s JOIN DBA_HIST_SNAPSHOT sn "
            "ON sn.snap_id = s.snap_id AND sn.dbid = s.dbid "
            "AND sn.instance_number = s.instance_number WHERE s.sql_id = :1", (row[0],)).fetchone()[0]
        require(type(points) is int and points >= 0, "invalid AWR plan-point count")
        evidence["plan_point_count"] = points
        if points == 0:
            absent("AWR_TOP_SQL_HAS_NO_PLAN_HISTORY", "the elapsed-time top AWR SQL ID has 0 matching snapshot intervals; its plan timeline cannot contain a point")
        return evidence
    except EnvironmentSkip:
        raise
    except Exception as exc:
        first = str(exc).splitlines()[0]
        if first.startswith(("ORA-00942", "ORA-01031")):
            evidence.update({"catalog": catalog, "external_error": first})
            absent("AWR_CATALOG_UNAVAILABLE", f"AWR prerequisite catalog {catalog} is unavailable: {first}")
        raise


def environment_skip_row(case, transport, lane, reason):
    require(reason["code"] in case.get("environment_skips", []),
            f"undeclared environment skip for {case['case_id']}")
    if reason["code"] == RETENTION_SOURCE_SKIP:
        require(reason.get("candidates")
                and all(item["external_error"].startswith("ORA-01466")
                        for item in reason["candidates"]),
                "retention source skip requires actual table-definition evidence")
    elif reason["code"] == RETENTION_HISTORY_SKIP:
        candidates = reason.get("candidates", [])
        require(len(candidates) == 5
                and [item.get("multiplier") for item in candidates] == [2, 4, 8, 16, 32]
                and all(item.get("stage") in {"timestamp_to_scn", "flashback_read"}
                        and item.get("external_error", "").startswith(
                            ("ORA-08180", "ORA-08186", "ORA-01466"))
                        for item in candidates)
                and any(item["external_error"].startswith(("ORA-08180", "ORA-08186"))
                        for item in candidates)
                and all(item["stage"] == "flashback_read"
                        or not item["external_error"].startswith("ORA-01466")
                        for item in candidates)
                and "scn_a" not in reason and "scn_b" not in reason,
                "retention history skip requires all five unavailable candidates, never expiry proof")
    else:
        verify_awr_skip_evidence(reason)
    return {"case_id": case["case_id"], "test_id": case.get("test_id", case["case_id"]),
            "tool": case["tool"], "level": case["level"], "lane": lane,
            "transport": transport, "expected": case["expect"], "actual": None,
            "verdict": "skip", "skip_reason": reason, "duration_ms": 0}


def run_verdict(rows):
    failed = [row["case_id"] for row in rows if row["verdict"] not in {"pass", "skip"}]
    for row in rows:
        if row["verdict"] == "skip":
            declaration = next((case for case in load_cases()
                                if case["case_id"] == row["case_id"]), None)
            require(declaration is not None, "skip has no file-backed declaration")
            environment_skip_row(declaration, row["transport"], row["lane"], row["skip_reason"])
    return "fail" if failed else "skip" if any(row["verdict"] == "skip" for row in rows) else "pass"


def ci_summary(results_path, summary_path, output_path):
    results = json.loads(results_path.read_text())
    rows = results["cases"]
    verdict = run_verdict(rows)
    if results.get("run_failure"):
        verdict = "fail"
    require(results.get("verdict") == verdict, "W4 declared verdict disagrees with case results")
    slots = collections.defaultdict(lambda: {"pass": 0, "fail": 0, "skip": 0, "duration_ms": 0})
    family_slots = collections.defaultdict(lambda: {"pass": 0, "fail": 0, "skip": 0, "duration_ms": 0})
    families = case_families()
    for row in rows:
        for slot in (slots[row["transport"]],
                     family_slots[(families.get(row["case_id"], "generated"), row["transport"])]):
            slot[row["verdict"]] += 1
            slot["duration_ms"] += row.get("duration_ms", 0)
    with summary_path.open("a") as out:
        out.write(f"W4 disposition: {verdict.upper()}\n\n")
        out.write("| Transport | Passed cases | Failed cases | Skipped cases | Duration ms |\n|---|---:|---:|---:|---:|\n")
        for transport, slot in sorted(slots.items()):
            out.write(f"| {transport} | {slot['pass']} | {slot['fail']} | {slot['skip']} | {slot['duration_ms']} |\n")
        # Per-family durations decide whether the 25-minute lane must split by family.
        out.write("\n| Family | Transport | Passed | Failed | Skipped | Duration ms |\n|---|---|---:|---:|---:|---:|\n")
        for (family, transport), slot in sorted(family_slots.items()):
            out.write(f"| {family} | {transport} | {slot['pass']} | {slot['fail']} | {slot['skip']} | {slot['duration_ms']} |\n")
        for row in rows:
            if row["verdict"] == "skip":
                reason = row["skip_reason"]
                out.write(f"\nSKIP {row['case_id']} ({row['transport']}): {reason['code']}: {reason['message']}\n")
        if results.get("run_failure"):
            out.write(f"\nRun failure: {results['run_failure']['class']}: {results['run_failure']['detail']}\n")
    with output_path.open("a") as out:
        out.write(f"verdict={verdict}\n")
    print(compact({"ci_verdict": verdict, "passed": sum(slot["pass"] for slot in slots.values()),
                   "failed": sum(slot["fail"] for slot in slots.values()),
                   "skipped": sum(slot["skip"] for slot in slots.values())}))
    require(verdict != "fail", "W4 results contain failures")


def case_families():
    """Map each file-backed case to its family file; generated contract cases have none."""
    families = {}
    for path in sorted(CASES.glob("*.json")):
        if path.name == "schema.json":
            continue
        data = json.loads(path.read_text())
        values = data if isinstance(data, list) else data.get("cases", [])
        for value in values:
            if isinstance(value, dict) and "case_id" in value:
                families[value["case_id"]] = path.stem
    return families


W4_SHARDS = ("aliases", "core")


def validate_shard_partition(manifest):
    """Every scheduled case belongs to exactly one shard, including new cases."""
    case_ids, shards = manifest["case_ids"], manifest["shards"]
    require(len(case_ids) == len(set(case_ids)), "duplicate case in W4 manifest")
    require(set(manifest["source_ids"]) == set(case_ids)
            and len(set(manifest["source_ids"].values())) == len(case_ids),
            "W4 manifest source identities are missing or duplicated")
    require(set(shards) == set(W4_SHARDS), "missing or unknown W4 shard")
    assigned = [case_id for shard in W4_SHARDS for case_id in shards[shard]]
    require(len(assigned) == len(set(assigned)), "case appears in multiple W4 shards")
    require(set(assigned) == set(case_ids), "W4 shards omit or invent a manifest case")


def shard_manifest(cases, lane, transport, required):
    # Selection comes from the executable case definitions, including the live
    # registry's generated aliases/contracts, rather than a list of case names.
    rows = [{"case_id": case["case_id"], "test_id": case.get("test_id", case["case_id"]),
             "source_case_id": case["case_id"],
             "lane": lane, "transport": transport,
             "shard": "aliases" if "alias_proof" in case else "core"} for case in cases]
    auxiliary = ["w4_error_malformed_frame", "rel012_i56_connect_phase", "w4_error_server_kill_restart"]
    if transport == "http":
        auxiliary += ["w4_http_auth_" + check[0] for check in HTTP_AUTH_CHECKS]
        auxiliary.append("w4_http_parallel_tools_list")
    rows += [{"case_id": case_id, "lane": lane, "transport": transport, "shard": "core"}
             for case_id in auxiliary]
    map_live_manifest_case_ids({"cases": rows}, json.loads(RELEASE_MANIFEST.read_text()), required)
    manifest = {"case_ids": sorted(row["case_id"] for row in rows),
                "source_ids": {row["case_id"]: row.get("source_case_id", row["case_id"]) for row in rows},
                "shards": {shard: sorted(row["case_id"] for row in rows if row["shard"] == shard)
                           for shard in W4_SHARDS}}
    validate_shard_partition(manifest)
    missing = sorted(required - set(manifest["case_ids"]))
    require(not missing, f"W4 shard schedule lacks required release cases: {', '.join(missing)}")
    return manifest


def map_scheduled_shard_case_ids(rows, manifest):
    # A generated alias can share the test ID of a file-backed core case.
    # Use the complete schedule to preserve ownership when only one shard ran.
    case_ids = {source: case_id for case_id, source in manifest["source_ids"].items()}
    for row in rows:
        row["case_id"] = case_ids.get(row["case_id"], row["case_id"])


def validate_shard_results(results, shard, transport):
    require(shard in W4_SHARDS and results.get("shard") == shard, "W4 result has the wrong shard")
    for field, width in (("binary_source_sha", 40), ("binary_sha256", 64)):
        require(isinstance(results.get(field), str)
                and re.fullmatch(f"[0-9a-f]{{{width}}}", results[field]),
                f"W4 shard lacks its exact {field}")
    require(results["binary_source_sha"] == results.get("checkout_sha"),
            "W4 shard binary and checkout are from different revisions")
    manifest = results["case_manifest"][transport]
    validate_shard_partition(manifest)
    rows = results["cases"]
    ids = [row["case_id"] for row in rows]
    require(all(row["transport"] == transport and row["lane"] == results["lane"] for row in rows),
            "W4 shard contains another lane or transport")
    require(not any(row.get("audit_pending_final_chain") for row in rows),
            "W4 shard still has unfinished alias audit verification")
    require(len(ids) == len(set(ids)) and set(ids) == set(manifest["shards"][shard]),
            "W4 shard rows differ from its complete manifest partition")
    require(results.get("audit_verification", {}).get(transport, {}).get("verified") is True,
            "W4 shard audit chain was not verified")


def merge_shards(paths, destination, lane, transport, summary_path, output_path):
    require(destination.name == "results.json", "merged W4 destination must be named results.json")
    require(destination.resolve() not in {path.resolve() for path in paths},
            "W4 merge destination must differ from every input")
    failed = {"lane": lane, "transports": [transport], "verdict": "fail", "cases": [],
              "run_failure": {"class": "DriverError", "detail": "W4 shard merge did not complete"}}
    persist_run_results(destination.parent, failed)
    try:
        _merge_shards(paths, destination, lane, transport, summary_path, output_path)
    except BaseException as exc:
        failed = json.loads(destination.read_text())
        failed.update(verdict="fail", run_failure={"class": type(exc).__name__, "detail": str(exc)[:240]})
        persist_run_results(destination.parent, failed)
        with output_path.open("a") as out:
            out.write("verdict=fail\n")
        with summary_path.open("a") as out:
            out.write(f"\nW4 {lane}/{transport} shard merge: FAIL: {failed['run_failure']['detail']}\n")
        raise


def _merge_shards(paths, destination, lane, transport, summary_path, output_path):
    require(len(paths) == len(W4_SHARDS), "missing W4 shard result")
    inputs = [json.loads(path.read_text()) for path in paths]
    require({result.get("shard") for result in inputs} == set(W4_SHARDS),
            "missing or duplicate W4 shard result")
    first = inputs[0]
    for path, result in zip(paths, inputs):
        for field in ("case_manifest", "checkout_sha", "binary_source_sha", "binary_sha256",
                      "capabilities", "registry", "cargo_test_output"):
            require(field in result and result[field] == first[field],
                    f"W4 shards disagree on {field}")
        ci_verdict(path, lane, summary_path, output_path, transport, result["shard"])
    merged = copy.deepcopy(first)
    merged["shard"] = None
    merged.pop("run_dir", None)
    merged["cases"] = [row for result in inputs for row in result["cases"]]
    manifest = merged["case_manifest"][transport]
    ids = [row["case_id"] for row in merged["cases"]]
    require(len(ids) == len(set(ids)) and set(ids) == set(manifest["case_ids"]),
            "merged W4 results are not disjoint and exhaustive")
    merged["fixture_runs"] = {f"{transport}/{result['shard']}": result["fixture_runs"][transport]
                              for result in inputs}
    merged["audit_verification"] = {transport: {
        "verified": True, "shards": {result["shard"]: result["audit_verification"][transport]
                                      for result in inputs}}}
    merged["summary"] = summary_table(merged["cases"])
    merged["verdict"] = run_verdict(merged["cases"])
    persist_run_results(destination.parent, merged)
    ci_verdict(destination, lane, summary_path, output_path, transport)


def ci_verdict(results_path, lane, summary_path, output_path, transport=None, shard=None):
    """The CI verdict step: pass only when every check over this run's own results passes.

    A missing or unparsable results.json, a cases.jsonl that differs from it, results
    from another checkout, a recorded run failure (including a run killed by a timeout,
    which leaves the primed "did not complete" failure), any red case, or a required
    manifest case missing on the checked transport(s) is red. A run of one transport is
    accepted only by the verdict for exactly that transport."""
    transports = (transport,) if transport else ("stdio", "http")
    results = json.loads(results_path.read_text())
    require(results.get("lane") == lane, f"W4 results are for lane {results.get('lane')!r}, not {lane}")
    require(results.get("transports") == list(transports),
            f"W4 results cover {results.get('transports')!r}, not {list(transports)}")
    require(results.get("shard") == shard, "W4 verdict must name the result's exact shard")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    require(results.get("checkout_sha") == head, "W4 results were not produced by this checkout")
    jsonl = results_path.with_name("cases.jsonl").read_text()
    require(jsonl.endswith("\n") or not jsonl, "W4 cases.jsonl is truncated")
    require([json.loads(line) for line in jsonl.splitlines()] == results["cases"],
            "W4 cases.jsonl differs from results.json")
    cargo_log = results_path.with_name("cargo-tests.log")
    cargo_log.write_text(results.get("cargo_test_output", ""))
    if shard is not None:
        require(transport is not None, "W4 shard verdict needs one transport")
        validate_shard_results(results, shard, transport)
        ci_summary(results_path, summary_path, output_path)
        return
    command = [sys.executable, str(MANIFEST), "--check-results", str(results_path), "--lane", lane,
               "--cargo-test-log", str(cargo_log)]
    for capability in results.get("capabilities", []):
        command += ["--capability", capability]
    for checked_transport in transports:
        checked = subprocess.run([*command, "--transport", checked_transport], cwd=ROOT, text=True,
                                 capture_output=True, check=False)
        print(checked.stdout, end="")
        print(checked.stderr, end="", file=sys.stderr)
        require(checked.returncode == 0, f"W4 release manifest check failed on {lane}/{checked_transport}")
    ci_summary(results_path, summary_path, output_path)


def ci_verdict_selftest():
    """Each way a W4 run can be incomplete or red must turn the CI verdict red."""
    lane = "free23"
    release = {case["case_id"]: case for case in json.loads(RELEASE_MANIFEST.read_text())}
    required = subprocess.run([sys.executable, str(MANIFEST), "--required-ids", "--lane", lane,
                               "--transport", "stdio", "--capability", "version:23"],
                              cwd=ROOT, text=True, capture_output=True, check=True).stdout.split()
    require(required, "release manifest has no required FREE 23ai cases")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()

    def green(transports=("stdio", "http")):
        return {"lane": lane, "verdict": "pass", "checkout_sha": head, "capabilities": ["version:23"],
                "transports": list(transports),
                "cases": [{"case_id": case_id, "lane": lane, "transport": transport, "verdict": "pass",
                           "test_id": release[case_id]["test_id"], "tool": "oracle_query", "duration_ms": 1}
                          for transport in transports for case_id in required],
                "cargo_test_output": "".join(
                    f"test {case['test_id'].split('::', 1)[-1]} ... ok\n"
                    for case in release.values() if case["reproducible"] == "unit")}

    def planted_failure(results):
        results["cases"][0]["verdict"] = "fail"
        results["verdict"] = "fail"

    def timed_out(results):
        # A job killed mid-run leaves run_lane's primed failure record in place.
        results.update(verdict="fail", run_failure={
            "class": "DriverError", "detail": "W4 run did not complete"})

    def missing_manifest_case(results):
        results["cases"] = [row for row in results["cases"]
                            if (row["case_id"], row["transport"]) != (required[0], "http")]

    directory = ROOT / "target/e2e/w4/selftest/ci-verdict"
    directory.mkdir(parents=True, exist_ok=True)
    results_path = directory / "results.json"
    summary_path, output_path = directory / "summary.md", directory / "output.txt"

    def run(mutate=None, after_write=None, transports=("stdio", "http"), check=None):
        results = green(transports)
        if mutate:
            mutate(results)
        results_path.write_text(json.dumps(results))
        results_path.with_name("cases.jsonl").write_text(
            "".join(compact(row) + "\n" for row in results["cases"]))
        if after_write:
            after_write()
        summary_path.write_text("")
        output_path.write_text("")
        with contextlib.redirect_stdout(open(os.devnull, "w")), \
                contextlib.redirect_stderr(open(os.devnull, "w")):
            ci_verdict(results_path, lane, summary_path, output_path, check)

    run()
    require(output_path.read_text() == "verdict=pass\n", "green W4 results did not pass the CI verdict")
    require("| Family | Transport |" in summary_path.read_text(), "CI summary has no per-family durations")
    for transport in ("stdio", "http"):
        run(transports=(transport,), check=transport)
        require(output_path.read_text() == "verdict=pass\n", f"green {transport}-only results did not pass")
    for label, transports, check in (("stdio_run_as_http", ("stdio",), "http"),
                                     ("stdio_run_as_both", ("stdio",), None),
                                     ("both_run_as_stdio", ("stdio", "http"), "stdio")):
        try:
            run(transports=transports, check=check)
        except (DriverError, OSError, ValueError):
            pass
        else:
            raise DriverError(f"CI verdict accepted {label}")

    def truncate_jsonl():
        jsonl = results_path.with_name("cases.jsonl")
        jsonl.write_text(jsonl.read_text()[:-40])

    for label, mutate, after_write in (
            ("missing_results", None, results_path.unlink),
            ("truncated_jsonl", None, truncate_jsonl),
            ("timeout", timed_out, None),
            ("planted_failing_case", planted_failure, None),
            ("missing_manifest_case", missing_manifest_case, None),
            ("other_checkout", lambda results: results.update(checkout_sha="0" * 40), None)):
        try:
            run(mutate, after_write)
        except (DriverError, OSError, ValueError):
            pass
        else:
            raise DriverError(f"CI verdict accepted {label}")
    for transport in ("stdio", "http"):
        # Unit fixtures exercise the real CI merger; live runs supply actual
        # rows, registry-derived manifests and independently verified audits.
        complete = green((transport,))
        alias_row = {**complete["cases"][0], "case_id": "w4_selftest_generated_alias"}
        complete["cases"].append(alias_row)
        complete.update(binary_source_sha=head, binary_sha256="a" * 64, registry=["oracle_query"],
                        fixture_runs={transport: "unit-only"},
                        audit_verification={transport: {"verified": True, "records": 1}})
        manifest = {"case_ids": sorted(row["case_id"] for row in complete["cases"]),
                    "source_ids": {row["case_id"]: row["case_id"] for row in complete["cases"]},
                    "shards": {"aliases": [alias_row["case_id"]], "core": list(required)}}
        validate_shard_partition(manifest)
        for label in ("omitted", "duplicated"):
            bad = copy.deepcopy(manifest)
            if label == "omitted":
                bad["shards"]["aliases"].clear()
            else:
                bad["shards"]["core"].append(alias_row["case_id"])
            try:
                validate_shard_partition(bad)
            except DriverError:
                pass
            else:
                raise DriverError(f"shard checker accepted {label} case")
        scheduled = load_cases() + [{"case_id": alias_row["case_id"], "alias_proof": {}}]
        planned = shard_manifest(scheduled, lane, transport, set(required))
        require(planned["shards"]["aliases"] == [alias_row["case_id"]]
                and len(planned["case_ids"]) == len(scheduled) + (9 if transport == "http" else 3),
                "generated shard manifest omitted or misassigned an executable case")
        require(planned["source_ids"]["rel012_i38_argument_class"] == "w4_get_source_argument_class",
                "file-backed case with a default test ID lost its release identity")
        alias_id = "w4_alias_arg_sample_rows_table_equivalent"
        release_id = "rel012_i40_common_name"
        planned = shard_manifest(scheduled + [{"case_id": alias_id, "alias_proof": {}}],
                                 lane, transport, set(required))
        require(planned["shards"]["aliases"] == sorted([alias_row["case_id"], alias_id])
                and release_id in planned["shards"]["core"],
                "generated alias and file-backed release case lost independent ownership")
        alias_result = {"case_id": alias_id, "test_id": alias_id}
        core_result = {"case_id": planned["source_ids"][release_id], "test_id": alias_id}
        map_scheduled_shard_case_ids([alias_result], planned)
        map_scheduled_shard_case_ids([core_result], planned)
        require(alias_result["case_id"] == alias_id and core_result["case_id"] == release_id,
                "shard result did not retain its scheduled case ID")
        paths = [directory / transport / shard / "results.json" for shard in W4_SHARDS]
        destination = directory / transport / "merged/results.json"

        def write_shards(mutate=None):
            for path, shard in zip(paths, W4_SHARDS):
                result = copy.deepcopy(complete)
                result.update(shard=shard, case_manifest={transport: copy.deepcopy(manifest)})
                result["cases"] = [row for row in result["cases"]
                                   if row["case_id"] in manifest["shards"][shard]]
                if mutate:
                    mutate(result)
                persist_run_results(path.parent, result)

        write_shards()
        with contextlib.redirect_stdout(open(os.devnull, "w")), \
                contextlib.redirect_stderr(open(os.devnull, "w")):
            merge_shards(paths, destination, lane, transport, summary_path, output_path)
        require(len(json.loads(destination.read_text())["cases"]) == len(complete["cases"]),
                "green W4 merge lost cases")
        for label, inputs, mutate in (
            ("missing_shard", paths[:1], None),
            ("duplicate_shard", [paths[0], paths[0]], None),
            ("missing_file", [paths[0], paths[1].with_name("missing.json")], None),
            ("missing_row", paths, lambda result: result["cases"].pop()),
            ("red_shard", paths, lambda result: result.update(verdict="fail", run_failure={
                "class": "DriverError", "detail": "unit timeout"})),
            ("unverified_audit", paths, lambda result: result["audit_verification"][transport].update(verified=False)),
            ("missing_partition", paths, lambda result: result.pop("case_manifest")),
            ("both_binaries_from_another_revision", paths,
             lambda result: result.update(binary_source_sha="0" * 40)),
            ("different_binary", paths, lambda result: result.update(binary_sha256="b" * 64)
             if result["shard"] == "aliases" else None),
            ("wrong_transport", paths, lambda result: result.update(transports=["stdio", "http"])),
            ("pending_audit", paths, lambda result: result["cases"][0].update(audit_pending_final_chain=True)),
        ):
            write_shards(mutate)
            try:
                with contextlib.redirect_stdout(open(os.devnull, "w")), \
                        contextlib.redirect_stderr(open(os.devnull, "w")):
                    merge_shards(inputs, destination, lane, transport, summary_path, output_path)
            except (DriverError, OSError, ValueError, KeyError):
                require(json.loads(destination.read_text())["verdict"] == "fail"
                        and output_path.read_text().endswith("verdict=fail\n"),
                        "failed shard merge left a green report")
            else:
                raise DriverError(f"W4 merger accepted {label}")
    print(compact({"selftest": "shard_partition_and_merge_fail_closed", "verdict": "pass"}))
    print(compact({"selftest": "ci_verdict_fail_closed", "verdict": "pass"}))


def select_cases(file_cases, generated_cases, selected):
    """Select file-backed or generated contract cases by their stable case id."""
    available = {case["case_id"] for case in file_cases + generated_cases}
    missing = selected - available
    require(not missing, f"unknown scoped W4 case(s): {', '.join(sorted(missing))}")
    return [case for case in file_cases + generated_cases if case["case_id"] in selected]


def select_requested_cases(file_cases, generated_cases, requested):
    """Resolve --case only after descriptors have generated contract cases."""
    if requested is None:
        return list(file_cases) + list(generated_cases)
    return select_cases(file_cases, generated_cases, set(requested))


def probe_expired_retention_scn(connection):
    """Prove unavailable history against the durable W4 registry.

    Probe the SCN before the current incarnation, then the prior incarnation's
    recorded start. On fresh databases the first read can predate W4_RUNS
    (ORA-01466). ORA-08181 at a boundary proves unavailable SCN history.
    The undo-age fallback requires ORA-01555 to establish physical undo expiry.
    """
    cursor = connection.cursor()
    current_scn, resetlogs_scn, prior_scn = cursor.execute(
        "SELECT CURRENT_SCN, RESETLOGS_CHANGE#, PRIOR_RESETLOGS_CHANGE# FROM V$DATABASE").fetchone()
    require(type(current_scn) is int and type(resetlogs_scn) is int
            and 0 < resetlogs_scn <= current_scn,
            "V$DATABASE did not report a valid current incarnation boundary")
    require(prior_scn is None or (type(prior_scn) is int and 0 <= prior_scn < resetlogs_scn),
            "V$DATABASE reported an invalid prior incarnation boundary")
    candidates = []
    if resetlogs_scn > 1:
        candidates.append(("before_current_incarnation", resetlogs_scn - 1))
    if prior_scn and prior_scn != resetlogs_scn - 1:
        candidates.append(("prior_incarnation_start", prior_scn))
    for strategy, scn in candidates:
        try:
            cursor.execute("BEGIN DBMS_FLASHBACK.ENABLE_AT_SYSTEM_CHANGE_NUMBER(:1); END;", (scn,))
            cursor.execute("SELECT COUNT(*) FROM W4_RIG.W4_RUNS").fetchone()
        except Exception as exc:
            message = str(exc).split("\n", 1)[0]
            match = re.match(r"ORA-(\d{5}):", message)
            code = int(match.group(1)) if match else None
            if code in {1555, 8180, 8181}:
                return {"strategy": strategy, "scn_a": scn, "scn_b": current_scn,
                        "resetlogs_change_scn": resetlogs_scn, "prior_resetlogs_change_scn": prior_scn,
                        "ora_code": code, "external_error": message}
            if code != 1466:
                raise DriverError(f"incarnation history probe failed unexpectedly: {message[:180]}") from exc
        finally:
            try:
                cursor.execute("BEGIN DBMS_FLASHBACK.DISABLE; END;")
            except Exception as cleanup:
                raise DriverError("retention probe could not disable flashback") from cleanup
    retention = cursor.execute("SELECT MAX(TUNED_UNDORETENTION) FROM V$UNDOSTAT").fetchone()[0]
    require(type(retention) is int and retention > 0,
            "V$UNDOSTAT did not report a positive tuned undo retention")
    current_scn = cursor.execute("SELECT CURRENT_SCN FROM V$DATABASE").fetchone()[0]
    require(type(current_scn) is int and current_scn > 0,
            "V$DATABASE did not report a positive current SCN")
    definition_errors = []
    unavailable_candidates = []
    readable_candidates = 0
    for multiplier in (2, 4, 8, 16, 32):
        seconds = retention * multiplier
        try:
            scn = cursor.execute(
                "SELECT TIMESTAMP_TO_SCN(SYSTIMESTAMP - NUMTODSINTERVAL(:1,'SECOND')) FROM DUAL",
                (seconds,)).fetchone()[0]
        except Exception as exc:
            message = str(exc)
            require(any(code in message for code in ("ORA-08180", "ORA-08186")),
                    f"retention SCN timestamp probe failed unexpectedly: {message[:180]}")
            unavailable_candidates.append({"stage": "timestamp_to_scn", "multiplier": multiplier,
                                           "seconds_past": seconds,
                                           "external_error": message.split("\n", 1)[0]})
            continue
        require(type(scn) is int and scn > 0, "retention timestamp probe returned no SCN")
        try:
            cursor.execute("BEGIN DBMS_FLASHBACK.ENABLE_AT_SYSTEM_CHANGE_NUMBER(:1); END;", (scn,))
            cursor.execute("SELECT COUNT(*) FROM W4_RIG.W4_RUNS").fetchone()
        except Exception as exc:
            message = str(exc)
            try:
                cursor.execute("BEGIN DBMS_FLASHBACK.DISABLE; END;")
            except Exception as cleanup:
                raise DriverError("retention probe could not disable flashback") from cleanup
            if any(code in message for code in ("ORA-01466", "ORA-08180", "ORA-08186")):
                candidate = {"stage": "flashback_read", "multiplier": multiplier,
                             "scn": scn, "seconds_past": seconds,
                             "external_error": message.split("\n", 1)[0]}
                unavailable_candidates.append(candidate)
                if "ORA-01466" in message:
                    definition_errors.append(candidate)
                continue
            if "ORA-01555" in message:
                return {"strategy": "undo_age", "ora_code": 1555,
                        "tuned_undo_retention_seconds": retention,
                        "seconds_past": seconds, "multiplier": multiplier,
                        "scn_a": scn, "scn_b": current_scn,
                        "external_error": message.split("\n", 1)[0]}
            raise DriverError(f"retention candidate {scn} failed unexpectedly: {message[:180]}") from exc
        else:
            cursor.execute("BEGIN DBMS_FLASHBACK.DISABLE; END;")
            readable_candidates += 1
    if len(unavailable_candidates) == 5 and len(definition_errors) != 5 and not readable_candidates:
        raise EnvironmentSkip({
            "code": RETENTION_HISTORY_SKIP,
            "message": "No retention-expired candidate is observable: Oracle SCN/snapshot history "
                       "is unavailable (ORA-08180/ORA-08186); these errors do not prove undo expiry",
            "tuned_undo_retention_seconds": retention, "candidates": unavailable_candidates})
    if len(definition_errors) == 5 and not readable_candidates:
        raise EnvironmentSkip({
            "code": RETENTION_SOURCE_SKIP,
            "message": "W4_RIG.W4_RUNS is newer than every SCN tested beyond tuned undo retention "
                       "(ORA-01466); no honest expired-SCN candidate exists on this database",
            "tuned_undo_retention_seconds": retention, "candidates": definition_errors})
    raise DriverError("lab retained every SCN tested beyond its reported undo retention")


def prepare_retention_probe(lane, settings):
    # Keep a failed flashback/cleanup probe off the independent reread connection.
    connection, _ = connect_admin(lane, settings)
    try:
        return probe_expired_retention_scn(connection)
    finally:
        connection.close()


def retention_precondition_failure_row(case, transport, lane, failure):
    return {"case_id": case["case_id"], "test_id": case.get("test_id", case["case_id"]),
            "tool": case["tool"], "level": case["level"], "lane": lane,
            "input_sha256": sha256({"tool": case["tool"], "level": case["level"],
                                    "arguments": case["call"]["arguments"],
                                    "precondition": "retention"}),
            "transport": transport, "expected": case["expect"], "actual": None,
            "verdict": "fail", "duration_ms": 0,
            "verification_failure": {"stage": "retention_precondition", **failure}}


def plsql_project_path(run_id, transport, lane):
    require(re.fullmatch(r"W4[0-9A-F]{10}", run_id) is not None
            and transport in {"stdio", "http"} and lane in {"free23", "xe21", "xe18"},
            "PL/SQL project needs an exact disposable fixture identity")
    return ROOT / "target/e2e/w4" / lane / f"plsql-{run_id}-{transport}"


def prepare_plsql_project(run_id, transport, lane):
    project = plsql_project_path(run_id, transport, lane)
    project.mkdir(parents=True, exist_ok=True)
    owner = "W4O_" + run_id
    # Source-derived column lineage is cross-checked against these real
    # fixture columns. The local package exercises the offline engine only.
    (project / "table.sql").write_text(
        f"CREATE TABLE {owner}.T_TYPES_{run_id} (ID NUMBER, N_VAL NUMBER, V_TEXT VARCHAR2(40));\n")
    (project / "view.sql").write_text(
        f"CREATE VIEW {owner}.V_TYPES_{run_id} AS SELECT ID, N_VAL, V_TEXT FROM {owner}.T_TYPES_{run_id};\n")
    (project / "package.sql").write_text(
        "CREATE OR REPLACE PACKAGE W4_ENGINE AS PROCEDURE q; END;\n")


def verify_positive_catalog_rows(reply):
    payload = tool_payload(reply)
    require(payload.get("isError") is not True, "catalog extraction did not succeed")
    value = payload["structuredContent"]
    if "snapshot" in value:
        value = value["snapshot"]
    rows = value.get("row_counts")
    require(isinstance(rows, list)
            and all(isinstance(row, dict) and isinstance(row.get("row_set"), str)
                    and type(row.get("row_count")) is int and row["row_count"] >= 0 for row in rows),
            "catalog extraction did not return real row counts")
    for kind in ("object", "column"):
        require(any(kind in row["row_set"].lower() and row["row_count"] > 0 for row in rows),
                f"catalog extraction contains no positive {kind} rowset")


def lock_fixture_statistics(connection, fixture_id):
    """Prevent automatic maintenance from evaluating fixture index functions.

    Only this disposable run's current objects are locked. Tables created later
    by the explicit dictionary statistics case remain available for its gather.
    """
    require(re.fullmatch(r"W4[0-9A-F]{10}", fixture_id) is not None,
            "statistics lock needs an exact disposable fixture id")
    owners = ["W4O_" + fixture_id, "W4X_" + fixture_id]
    for owner in owners:
        connection.cursor().execute("BEGIN DBMS_STATS.LOCK_SCHEMA_STATS(:owner); END;", {"owner": owner})
    rows = connection.cursor().execute(
        "SELECT OWNER,TABLE_NAME,STATTYPE_LOCKED FROM DBA_TAB_STATISTICS "
        "WHERE OWNER IN (:owner,:cross) AND PARTITION_NAME IS NULL ORDER BY OWNER,TABLE_NAME",
        {"owner": owners[0], "cross": owners[1]}).fetchall()
    require(rows and all(row[2] == "ALL" for row in rows),
            "automatic statistics fixture isolation was not established")
    return [{"owner": owner, "table": table, "lock": locked} for owner, table, locked in rows]


def manifest_unit_commands(release_cases):
    commands = []
    for case in release_cases:
        if case["reproducible"] != "unit":
            continue
        crate, name = case["test_id"].split("::", 1)
        require(re.fullmatch(r"oraclemcp(?:_[a-z]+)?", crate) is not None
                and re.fullmatch(r"[a-z0-9_]+(?:::[a-z0-9_]+)+", name) is not None,
                "manifest unit identity must name a workspace crate and exact Rust test")
        package = crate.replace("_", "-")
        target = ["--bin", "oraclemcp"] if crate == "oraclemcp" and name.startswith("tests::") else ["--lib"]
        commands.append((name, ["cargo", "test", "--color", "never", "-p", package,
                                *target, name, "--", "--exact"]))
    return commands


def verify_manifest_unit_result(name, exit_code, output):
    require(exit_code == 0
            and re.search(r"^test\s+" + re.escape(name) + r"\s+\.\.\.\s+ok\s*$", output, re.M)
            and "test result: ok. 1 passed; 0 failed; 0 ignored;" in output,
            f"manifest unit test did not execute and pass exactly once: {name}")


def run_manifest_units(work, env, output):
    """Full W4 carries real, unmodified evidence for every governed Rust case."""
    release = json.loads(RELEASE_MANIFEST.read_text())
    for index, (name, command) in enumerate(manifest_unit_commands(release)):
        log = work / f"manifest-unit-{index}.log"
        with log.open("w") as stream:
            result = subprocess.run(command, cwd=ROOT, env=env, stdout=stream,
                                    stderr=subprocess.STDOUT, timeout=600)
        raw = log.read_text()
        # The CI artifact includes results.json, so preserve the unchanged
        # output there rather than referring only to runner-local log paths.
        output["cargo_test_output"] = output.get("cargo_test_output", "") + raw
        if result.returncode != 0:
            print(raw, file=sys.stderr, end="")
        verify_manifest_unit_result(name, result.returncode, raw)


def persist_run_results(base, output):
    base.mkdir(parents=True, exist_ok=True)
    (base / "results.json").write_text(json.dumps(output, indent=2, sort_keys=True) + "\n")
    (base / "cases.jsonl").write_text("".join(compact(row) + "\n" for row in output["cases"]))


def record_case_progress(base, row):
    # Preserve completed-case evidence when CI kills the process before the
    # final report. The initial results.json remains a failing run verdict.
    with (base / "cases.jsonl").open("a") as progress:
        progress.write(compact(row) + "\n")
    print(compact({"event": "w4_case_complete", "case_id": row["case_id"],
                   "transport": row["transport"], "duration_ms": row["duration_ms"],
                   "verdict": "pending_audit" if row.get("audit_pending_final_chain") else row["verdict"],
                   "audit_pending_final_chain": row.get("audit_pending_final_chain", False)}),
          file=sys.stderr, flush=True)


def selected_transports(args):
    return (args.transport,) if getattr(args, "transport", None) else ("stdio", "http")


def manifest_unit_evidence(paths):
    """Unmodified logs of an earlier manifest-unit run (the CI build job), never empty."""
    text = ""
    for path in paths:
        raw = path.read_text()
        require(raw.strip() and "test result: ok." in raw, f"manifest unit log is empty or not green: {path}")
        text += raw
    return text


def manifest_units_only(log_path):
    """Run the governed Rust manifest units once and write their unmodified combined output."""
    env = {name: value for name, value in os.environ.items() if not name.startswith("ORACLEMCP_")}
    log_path.parent.mkdir(parents=True, exist_ok=True)
    output = {}
    run_manifest_units(log_path.parent, env, output)
    log_path.write_text(output["cargo_test_output"])
    print(compact({"manifest_units": str(log_path), "verdict": "pass"}))


def run_lane(args):
    base = ROOT / "target/e2e/w4" / args.lane
    output = {"lane": args.lane, "verdict": "fail", "checkout_sha": subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        "binary_source_sha": args.binary_source_sha, "binary_sha256": None,
        "fixture_runs": {}, "capabilities": [], "registry": [], "cases": [], "summary": {},
        "cargo_test_logs": [str(path) for path in args.cargo_test_log],
        "shard": getattr(args, "shard", None),
        "transports": list(selected_transports(args)),
        "run_failure": {"class": "DriverError", "detail": "W4 run did not complete"}}
    persist_run_results(base, output)
    try:
        _run_lane(args, output)
    except BaseException as exc:
        output["verdict"] = "fail"
        output["summary"] = summary_table(output["cases"])
        output["run_failure"] = {"class": type(exc).__name__, "detail": str(exc)[:240]}
        persist_run_results(base, output)
        raise
    finally:
        if output.get("run_dir"):
            persist_run_results(Path(output["run_dir"]), output)


def _run_lane(args, output):
    shard = getattr(args, "shard", None)
    settings = load_lane(HERE / "rig.toml", args.lane)
    config = json.loads(CAPABILITIES.read_text())
    require(config.get("schema_version") == 1 and args.lane in config.get("lanes", {}),
            "capability matrix has no declared lane")
    capabilities, connection, password = probe_capabilities(args.lane, settings, config)
    impact.release_clock(connection)
    base = ROOT / "target/e2e/w4" / args.lane
    base.mkdir(parents=True, exist_ok=True)
    run_id = "w4-" + secrets.token_hex(8)
    work = base / run_id
    work.mkdir(parents=True, exist_ok=True)
    output["run_dir"] = str(work)
    port = pick_port()
    audience = write_lab_config(work / "profiles.toml", args.lane, settings["dsn"], port,
                               metadata_pool=args.metadata_pool,
                               metadata_read_only_transaction=args.metadata_read_only_transaction,
                               diagnostics_pack_licensed=args.diagnostics_pack_licensed)
    secret = secrets.token_hex(32)
    key = secrets.token_hex(32)
    env = {name: value for name, value in os.environ.items() if not name.startswith("ORACLEMCP_")}
    env.update({"ORACLEMCP_CONFIG": str(work / "profiles.toml"), "ORACLEMCP_AUDIT_KEY": key,
                "W4_DB_PASSWORD": password, "W4_OAUTH_SECRET": secret})
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    binary = args.binary or target_dir / "release/oraclemcp"
    checkout_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    built_here = False
    if not binary.is_file() and not args.binary:
        build = subprocess.run(["cargo", "build", "--release", "-p", "oraclemcp", "--bin", "oraclemcp"],
                               cwd=ROOT, env={**env, "CARGO_TARGET_DIR": str(target_dir),
                                              "CARGO_BUILD_JOBS": os.environ.get("CARGO_BUILD_JOBS", "16")},
                               timeout=1200)
        require(build.returncode == 0, "scoped release binary build failed")
        built_here = True
    require(binary.is_file(), "release binary not found")
    require(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() == checkout_sha,
            "checkout revision changed while preparing the binary")
    binary_sha256 = hashlib.sha256(binary.read_bytes()).hexdigest()
    family_cases = [case for case in load_cases() if impact.conditional_ddl_on_lane(case, capabilities)]
    release_ids = {case["case_id"]: case["test_id"] for case in json.loads(
        (ROOT / "scripts/e2e/cases/release_0_12.json").read_text())}
    for case in family_cases:
        if case["case_id"] in release_ids:
            case["test_id"] = release_ids[case["case_id"]]
    rows, descriptors, fixture_runs, selected_case_ids = [], None, {}, set()
    check_coverage = args.coverage_report or not (args.contract_only or args.case or args.alias_contracts_only)
    timeout_calibrations = {}
    output.update({"checkout_sha": checkout_sha,
                   "binary_source_sha": args.binary_source_sha or (checkout_sha if built_here else None),
                   "binary_sha256": binary_sha256, "fixture_runs": fixture_runs,
                   "capabilities": sorted(capabilities), "cases": rows})
    barriers = BarrierPool()
    try:
        if not args.case and not args.contract_only and not args.alias_contracts_only:
            release_cases = json.loads(RELEASE_MANIFEST.read_text())
            if args.cargo_test_log:
                output["cargo_test_output"] = manifest_unit_evidence(args.cargo_test_log)
            else:
                run_manifest_units(work, {**env, "CARGO_TARGET_DIR": str(target_dir)}, output)
            for transport in selected_transports(args):
                verify_manifest_schedule(family_cases, release_cases,
                                         manifest_required(args.lane, transport, capabilities), transport)
        for transport in selected_transports(args):
            state = work / transport / "state"
            state.mkdir(parents=True, exist_ok=True)
            audit_path = state / "oraclemcp/audit/audit.jsonl"
            fixture_id = None
            package_lane = None
            client = None
            try:
                if not args.contract_only:
                    fixture_id = new_run_id()
                    with (work / "fixture.jsonl").open("a") as fixture_log:
                        with contextlib.redirect_stdout(fixture_log):
                            fixture_setup(args.lane, settings, fixture_id,
                                          owner_password_sink=lambda value: env.__setitem__("W4_OWNER_PASSWORD", value),
                                          cross_password_sink=lambda value: env.__setitem__("W4_CROSS_PASSWORD", value),
                                          limited_password_sink=lambda value: env.__setitem__("W4_LIMITED_PASSWORD", value))
                    fixture_runs[transport] = fixture_id
                    output.setdefault("statistics_locks", {})[transport] = lock_fixture_statistics(connection, fixture_id)
                    owner = "W4O_" + fixture_id
                    wait_for_setup_ready(
                        settings, password,
                        f"SELECT ID FROM {owner}.T_PARENT_{fixture_id} WHERE ROWNUM <= 1")
                    if any(case.get("profile_variant") in {"synthetic_owner", "synthetic_owner_rw", "synthetic_owner_compile", "synthetic_owner_short", "synthetic_owner_policy"}
                           for case in family_cases if transport in case["transports"]):
                        # The disposable owner needs the same FGA catalog proof
                        # that every served relation read requires.
                        connection.cursor().execute(f"GRANT SELECT ANY DICTIONARY TO {owner}")
                    fixture_options = dict(owner=owner, cross="W4X_" + fixture_id,
                                           metadata_pool=args.metadata_pool,
                                           metadata_read_only_transaction=args.metadata_read_only_transaction,
                                           diagnostics_pack_licensed=args.diagnostics_pack_licensed)
                    write_lab_config(work / "profiles.toml", args.lane, settings["dsn"], port, **fixture_options)
                needs_retention_probe = shard != "aliases" and not args.alias_contracts_only and any(
                    case.get("runtime_retention_probe")
                    and (not args.case or case["case_id"] in args.case)
                    and transport in case["transports"]
                    for case in family_cases)
                retention_skip = None
                retention_failure = None
                try:
                    retention_probe = (prepare_retention_probe(args.lane, settings)
                                       if needs_retention_probe else None)
                except EnvironmentSkip as exc:
                    retention_probe = None
                    retention_skip = exc.reason
                except Exception as exc:
                    retention_probe = None
                    retention_failure = {"class": type(exc).__name__, "detail": str(exc)[:240]}
                awr_skip = None
                if shard != "aliases" and not args.alias_contracts_only and any(case.get("runtime_awr_probe")
                       and (not args.case or case["case_id"] in args.case)
                       and transport in case["transports"] for case in family_cases):
                    try:
                        probe_awr_environment(connection, diagnostics_pack_licensed=args.diagnostics_pack_licensed)
                    except EnvironmentSkip as exc:
                        awr_skip = exc.reason
                client_env = {**env, "XDG_STATE_HOME": str(state)}
                expanded_family = ([] if args.contract_only else [
                    freshen_vsql_marker(expand_case(case, fixture_id, transport, args.lane)) for case in family_cases
                    if transport in case["transports"]])
                if retention_probe is not None:
                    for case in expanded_family:
                        if case.get("runtime_retention_probe"):
                            arguments = case["call"]["arguments"]
                            arguments["scn_a"] = retention_probe["scn_a"]
                            arguments["scn_b"] = retention_probe["scn_b"]
                            case["expect"]["ora_code"] = retention_probe["ora_code"]
                            case["retention_probe"] = retention_probe
                for case in expanded_family:
                    if (not args.alias_contracts_only and case.get("setup_phase") == "before_server"
                            and (not args.case or case["case_id"] in args.case)
                            and set(case["requires"]) <= capabilities):
                        apply_setup(connection, case["setup"])
                        if "setup_ready_sql" in case:
                            wait_for_setup_ready(settings, password, case["setup_ready_sql"])
                if fixture_id is not None:
                    prepare_plsql_project(fixture_id, transport, args.lane)
                    output["statistics_locks"][transport] = lock_fixture_statistics(connection, fixture_id)
                needs_streaming = any(
                    "progress_token" in case.get("call", {})
                    and (not args.case or case["case_id"] in args.case)
                    for case in expanded_family)
                client = (StdioClient(binary, args.lane, client_env) if transport == "stdio"
                          else HttpClient(binary, args.lane, client_env, port, secret, audience,
                                          streaming=needs_streaming))
                initialize(client)
                if not args.case and shard != "aliases":
                    rows.append(run_malformed_frame(client, args.lane, transport))
                if transport == "http" and not args.case and shard != "aliases":
                    rows.extend(run_http_auth_family(client, args.lane))
                    rows.append(run_http_parallel_discovery(client, args.lane, barriers))
                elevate(client, "ADMIN")
                discovered = list_tools(client)
                output["plsql_registry"] = plsql.registry_coverage(
                    sys.modules[__name__], discovered, family_cases)
                for case in family_cases:
                    if set(case["requires"]) <= capabilities and not custom_tools.is_case(case):
                        require(case["tool"] in discovered,
                                f"supported case {case['case_id']} names unadvertised tool {case['tool']}")
                if descriptors is None:
                    descriptors = discovered
                else:
                    require(set(descriptors) == set(discovered), "stdio/HTTP tool registries differ")
                dropped = tool_payload(client.rpc("tools/call", {
                    "name": "oracle_set_session_level", "arguments": {"action": "drop"}}))
                require(dropped.get("structuredContent", {}).get("session", {}).get("current_level") == "READ_ONLY",
                        "could not return to READ_ONLY after discovery")
                generated_aliases = []
                if check_coverage or (fixture_id and not args.contract_only):
                    document = json.loads(subprocess.check_output(
                        [str(binary), "--json", "robot-docs", "tools"], text=True))
                    documented = edition_registry_tools(
                        binary, transport, client_env, args.lane, settings["dsn"], fixture_id, discovered)
                    index = aliases.registry_index(sys.modules[__name__], documented, document)
                    if check_coverage:
                        verify_coverage({name: index.get(name, {}) for name in discovered}, family_cases,
                                        base / "coverage.json" if args.coverage_report else None)
                    if fixture_id and not args.contract_only:
                        generated_aliases = aliases.generated_cases(sys.modules[__name__], index,
                            expanded_family, args.lane, fixture_id, transport)
                generated_cases = generated_aliases + list(generic_contract_cases(
                    discovered, args.lane, contract_baselines(expanded_family)))
                available_here = {case["case_id"] for case in expanded_family + generated_cases}
                requested_here = set(args.case or ()) & available_here
                selected_case_ids.update(requested_here)
                selected_family = ([case for case in expanded_family if case["case_id"] in {value["case_id"] for value in aliases.load_rules(sys.modules[__name__])["cases"]}]
                                   if args.alias_contracts_only else expanded_family)
                cases = select_requested_cases(selected_family, generated_cases,
                                               requested_here if args.case else None)
                if not args.case and not args.contract_only and not args.alias_contracts_only:
                    manifest = shard_manifest(cases, args.lane, transport,
                                              manifest_required(args.lane, transport, capabilities))
                    output.setdefault("case_manifest", {})[transport] = manifest
                    if shard is not None:
                        selected = {manifest["source_ids"][case_id] for case_id in manifest["shards"][shard]}
                        cases = [case for case in cases if case["case_id"] in selected]
                def fresh_client(previous, env):
                    retire_client(previous)
                    new = (StdioClient(binary, args.lane, env) if transport == "stdio"
                           else HttpClient(binary, args.lane, env, port, secret, audience,
                                           streaming=needs_streaming))
                    initialize(new)
                    return new

                current_level = "READ_ONLY"
                current_profile = args.lane
                for case in cases:
                    print(compact({"event": "w4_case_start", "case_id": case["case_id"],
                                   "transport": transport}), file=sys.stderr, flush=True)
                    if case.get("runtime_retention_probe") and retention_failure is not None:
                        rows.append(retention_precondition_failure_row(
                            case, transport, args.lane, retention_failure))
                        continue
                    if case.get("runtime_awr_probe") and awr_skip is not None:
                        rows.append(environment_skip_row(case, transport, args.lane, awr_skip))
                        continue
                    if case.get("runtime_retention_probe") and retention_skip is not None:
                        rows.append(environment_skip_row(case, transport, args.lane, retention_skip))
                        continue
                    if custom_tools.is_case(case):
                        if package_lane is None:
                            package_lane = custom_tools.PackageLane(
                                sys.modules[__name__], [item for item in cases if custom_tools.is_case(item)],
                                binary, args.lane, transport, fixture_id, connection, settings, env, work, secret)
                        row = package_lane.run(case)
                        rows.append(row)
                        record_case_progress(base, row)
                        continue
                    variant = case.get("profile_variant")
                    desired_profile = (args.lane + "_raw" if variant == "synthetic_raw"
                                       else args.lane + "_licensed" if variant == "synthetic_licensed"
                                       else args.lane + "_owner" if variant == "synthetic_owner"
                                       else args.lane + "_owner_short" if variant == "synthetic_owner_short"
                                       else args.lane + "_owner_rw" if variant in {"synthetic_owner_rw", "synthetic_owner_compile"}
                                       else args.lane + "_owner_policy" if variant == "synthetic_owner_policy"
                                       else args.lane + "_cross_rw" if variant == "synthetic_cross_rw"
                                       else args.lane + "_cross_rw_no_dictionary" if variant == "synthetic_cross_rw_no_dictionary"
                                       else args.lane + "_cross_rw_strict" if variant == "synthetic_cross_rw_strict"
                                       else args.lane + "_cross_security" if variant == "synthetic_cross_security"
                                       else args.lane + "_cross_security_strict" if variant == "synthetic_cross_security_strict"
                                       else args.lane + "_trusted_views" if variant == "trusted_views"
                                       else args.lane + "_protected" if variant == "protected"
                                       else args.lane + "_capped" if variant == "capped_rw"
                                       else args.lane + "_short_admin" if variant == "short_admin"
                                       else args.lane)
                    with case_flashback_grant(case, args.lane, settings,
                                             "W4O_" + fixture_id if fixture_id else None):
                        # A cold client prevents a cached missing grant from entering a positive
                        # case and keeps the dependency deadline off a previously busy lane.
                        case_env = client_env
                        case_audit = audit_path
                        timeout_case = case["case_id"] == DEPENDENCY_TIMEOUT_CASE
                        if timeout_case:
                            config_path = work / f"{transport}-dependency-deadline.toml"
                            write_lab_config(config_path, args.lane, settings["dsn"], port,
                                             impact_dependency_timeout_ms=1, **fixture_options)
                            # Its own state home: a different config must not attach to the lane broker.
                            case_env = {**client_env, "ORACLEMCP_CONFIG": str(config_path),
                                        "XDG_STATE_HOME": str(work / f"{transport}-dependency-deadline-state")}
                            # Its audit lives in that state home; the case checks and verifies it there.
                            case_audit = Path(case_env["XDG_STATE_HOME"]) / "oraclemcp/audit/audit.jsonl"
                        isolated = case.get("flashback_grant_owner") is True or timeout_case
                        if isolated:
                            client = fresh_client(client, case_env)
                            current_profile = args.lane
                            current_level = "READ_ONLY"
                        if desired_profile != current_profile:
                            if current_level != "READ_ONLY":
                                dropped = tool_payload(client.rpc("tools/call", {
                                    "name": "oracle_set_session_level", "arguments": {"action": "drop"}}))
                                require(dropped.get("structuredContent", {}).get("session", {}).get("current_level") == "READ_ONLY",
                                        "failed to drop before profile switch")
                            switched = tool_payload(client.rpc("tools/call", {
                                "name": "oracle_switch_profile", "arguments": {"profile": desired_profile}}))
                            require(switched.get("isError") is not True,
                                    f"could not switch to W4 profile {desired_profile}")
                            current_profile = desired_profile
                            current_level = "READ_ONLY"
                        if case["level"] != current_level:
                            if current_level != "READ_ONLY":
                                dropped = tool_payload(client.rpc("tools/call", {
                                    "name": "oracle_set_session_level", "arguments": {"action": "drop"}}))
                                require(dropped.get("structuredContent", {}).get("session", {}).get("current_level") == "READ_ONLY",
                                        "failed to drop between case levels")
                            elevate(client, case["level"])
                            current_level = case["level"]
                        row = run_case(client, case, transport, args.lane, capabilities, connection,
                                       barriers, binary, case_audit, case_env,
                                       discovered.get(case["tool"]), timeout_calibrations=timeout_calibrations)
                    if case.get("flashback_grant_owner"):
                        row["flashback_grant"] = {"scope": "case", "revoked": True}
                    rows.append(row)
                    record_case_progress(base, row)
                    cancelled_mutation = case["call"].get("cancel_mutation_audit") is True
                    # A killed wire, or a held workspace a failed case never undid, must not
                    # leak into the next case's session.
                    killed_in_steps = any("kill_served_sessions" in step
                                          or (step.get("arguments", {}).get("hold") is True
                                              and case["case_id"].startswith("w4_request_grant_"))
                                          for step in case.get("steps", []))
                    if ("kill_served_session_dml_user" in case["call"] or cancelled_mutation
                            or killed_in_steps
                            or isolated
                            or "queued_read" in case["call"]):
                        # A killed session, and every cancelled mutation whose wire outcome
                        # dispatch quarantined, cannot service the normal level drop. Restart
                        # at the lane's READ_ONLY baseline before another selected W4 case.
                        client = fresh_client(client, client_env)
                        current_profile = args.lane
                        current_level = "READ_ONLY"
                        if timeout_case:
                            require(audit_verify(binary, case_audit, case_env),
                                    f"{transport}: dependency-deadline audit chain verification failed")
                    if "steps" in case or "alias_proof" in case:
                        # Steps may elevate, expire or drop the session level on
                        # their own; re-establish the tracked READ_ONLY baseline.
                        dropped = tool_payload(client.rpc("tools/call", {
                            "name": "oracle_set_session_level", "arguments": {"action": "drop"}}))
                        require(dropped.get("structuredContent", {}).get("session", {}).get("current_level") == "READ_ONLY",
                                "failed to drop after a multi-step case")
                        current_level = "READ_ONLY"
                if (not args.case and not args.contract_only and not args.alias_contracts_only
                        and shard != "aliases"):
                    rows.append(run_doctor_manifest_case(binary, args.lane, transport))
                if not args.case and shard != "aliases":
                    restart_row, replacement = run_restart_recovery(
                        client, binary, args.lane, client_env, transport, port,
                        secret, audience, discovered)
                    rows.append(restart_row)
                    if replacement is not None:
                        client = replacement
                audit_verified = audit_path.exists() and audit_verify(binary, audit_path, client_env)
                output.setdefault("audit_verification", {})[transport] = {
                    "verified": audit_verified, "records": len(audit_records(audit_path))}
                aliases.finalize_audit_rows(rows, args.lane, transport, audit_verified)
                require(audit_verified, f"{transport}: final audit chain verification failed")
            finally:
                try:
                    if package_lane is not None:
                        package_lane.close()
                finally:
                    try:
                        if client is not None:
                            client.close()
                    finally:
                        if fixture_id is not None:
                            with (work / "fixture.jsonl").open("a") as fixture_log:
                                with contextlib.redirect_stdout(fixture_log):
                                    fixture_teardown(args.lane, settings, fixture_id)
                env.pop("W4_OWNER_PASSWORD", None)
        if args.case:
            missing = set(args.case) - selected_case_ids
            require(not missing, f"unknown scoped W4 case(s): {', '.join(sorted(missing))}")
        if shard is not None:
            map_scheduled_shard_case_ids(rows, output["case_manifest"][args.transport])
            validate_shard_results(output, shard, args.transport)
        elif not args.case and not args.contract_only and not args.alias_contracts_only:
            required = set().union(*(manifest_required(args.lane, transport, capabilities)
                                     for transport in selected_transports(args)))
            map_live_manifest_case_ids(output, json.loads(RELEASE_MANIFEST.read_text()), required)
        verdict = run_verdict(rows)
        output.update({"verdict": verdict, "registry": sorted(descriptors),
                       "summary": summary_table(rows)})
        output.pop("run_failure", None)
        results_path = base / "results.json"
        persist_run_results(base, output)
        failed = [row["case_id"] for row in rows if row["verdict"] not in {"pass", "skip"}]
        require(verdict != "fail", f"red W4 cases: {', '.join(failed[:12])} ({len(failed)} total)")
        if not args.contract_only and not args.case and not args.alias_contracts_only and shard is None:
            for transport in selected_transports(args):
                enforce_manifest(results_path, args.lane, transport, capabilities)
        print(compact({"lane": args.lane, "registry_count": len(descriptors),
                       "cases": len(rows), "verdict": verdict, "results": str(results_path)}))
    finally:
        connection.close()


def retention_probe_selftest():
    class RetentionProbeConnection:
        """Unit-only cursor covering timestamp history errors, not live proof."""
        def __init__(self, timestamp_error):
            self.timestamp_error = timestamp_error
            self.timestamp_seconds = []

        def cursor(self):
            return self

        def execute(self, sql, binds=()):
            if sql == "SELECT CURRENT_SCN, RESETLOGS_CHANGE#, PRIOR_RESETLOGS_CHANGE# FROM V$DATABASE":
                self.row = (10000, 1, 0)
            elif "MAX(TUNED_UNDORETENTION)" in sql:
                self.row = (100,)
            elif "CURRENT_SCN FROM V$DATABASE" in sql:
                self.row = (10000,)
            elif "TIMESTAMP_TO_SCN" in sql:
                self.timestamp_seconds.append(binds[0])
                if len(self.timestamp_seconds) == 1:
                    raise RuntimeError(self.timestamp_error)
                self.row = (9000,)
            elif "SELECT COUNT(*) FROM W4_RIG.W4_RUNS" in sql:
                raise RuntimeError("ORA-01555: snapshot too old")
            else:
                require(sql.startswith("BEGIN DBMS_FLASHBACK."),
                        f"unexpected retention selftest SQL: {sql}")
            return self

        def fetchone(self):
            return self.row

    class IncarnationConnection(RetentionProbeConnection):
        """Unit proof only; live labs independently confirm the real boundary."""
        def __init__(self, error="ORA-08181: invalid SCN", cleanup_error=False):
            super().__init__(None)
            self.error, self.cleanup_error = error, cleanup_error
            self.enabled, self.disabled = [], 0

        def execute(self, sql, binds=()):
            if sql == "SELECT CURRENT_SCN, RESETLOGS_CHANGE#, PRIOR_RESETLOGS_CHANGE# FROM V$DATABASE":
                self.row = (10000, 2000, 137)
                return self
            if "ENABLE_AT_SYSTEM_CHANGE_NUMBER" in sql:
                self.enabled.append(binds[0])
                raise RuntimeError(self.error)
            if "DBMS_FLASHBACK.DISABLE" in sql:
                self.disabled += 1
                if self.cleanup_error:
                    raise RuntimeError("ORA-03113: cleanup failed")
                return self
            return super().execute(sql, binds)

    boundary = IncarnationConnection()
    proof = probe_expired_retention_scn(boundary)
    require(proof["scn_a"] == proof["resetlogs_change_scn"] - 1 == 1999
            and proof["scn_b"] == 10000 and proof["ora_code"] == 8181
            and proof["strategy"] == "before_current_incarnation"
            and boundary.enabled == [1999] and boundary.disabled == 1
            and not boundary.timestamp_seconds,
            "incarnation probe did not prove the exact database-derived boundary")

    class NewRegistryConnection(IncarnationConnection):
        """The first snapshot predates the table; the older SCN fails at enable."""
        def execute(self, sql, binds=()):
            if "ENABLE_AT_SYSTEM_CHANGE_NUMBER" in sql and binds == (1999,):
                self.enabled.append(binds[0])
                return self
            if "SELECT COUNT(*) FROM W4_RIG.W4_RUNS" in sql:
                raise RuntimeError("ORA-01466: table definition has changed")
            return super().execute(sql, binds)

    fresh = NewRegistryConnection()
    older = probe_expired_retention_scn(fresh)
    require(fresh.enabled == [1999, 137] and fresh.disabled == 2 and not fresh.timestamp_seconds
            and older["strategy"] == "prior_incarnation_start"
            and older["scn_a"] == older["prior_resetlogs_change_scn"] == 137
            and older["scn_b"] == 10000 and older["ora_code"] == 8181
            and older["external_error"] == "ORA-08181: invalid SCN",
            "a new registry must use Oracle's actual refusal at the prior incarnation boundary")
    case = next(case for case in load_cases() if case.get("runtime_retention_probe"))
    for broken in (IncarnationConnection("ORA-00942: missing table"),
                   IncarnationConnection(cleanup_error=True)):
        try:
            probe_expired_retention_scn(broken)
        except EnvironmentSkip:
            raise DriverError("failed boundary preparation was hidden as a skip")
        except DriverError as exc:
            row = retention_precondition_failure_row(case, "stdio", "free23", {
                "class": type(exc).__name__, "detail": str(exc)})
            following = {**row, "case_id": "following", "verdict": "pass"}
            require(run_verdict([row, following]) == "fail"
                    and row["actual"] is None
                    and row["verification_failure"]["stage"] == "retention_precondition"
                    and summary_table([row, following])["oracle_diff"]["stdio"]
                    == {"pass": 1, "fail": 1, "skip": 0},
                    "failed retention precondition lost its per-case failure or later result")
        else:
            raise DriverError("unexpected or unclean boundary preparation passed")
    print(compact({"selftest": "retention_incarnation_boundary_and_per_case_failure",
                   "verdict": "pass"}))

    for code in ("ORA-08180", "ORA-08186"):
        connection = RetentionProbeConnection(code)
        result = probe_expired_retention_scn(connection)
        require(connection.timestamp_seconds == [200, 400],
                f"{code} did not continue to the next retention multiplier")
        require(result["multiplier"] == 4 and result["seconds_past"] == 400
                and result["scn_a"] == 9000 and result["scn_b"] == 10000
                and result["external_error"].startswith("ORA-01555"),
                f"{code} produced incorrect retention evidence: {result}")
        print(compact({"selftest": f"retention_timestamp_{code}_continues",
                       "verdict": "pass"}))
    connection = RetentionProbeConnection("ORA-00942: table or view does not exist")
    try:
        probe_expired_retention_scn(connection)
    except DriverError as exc:
        require("ORA-00942" in str(exc) and connection.timestamp_seconds == [200],
                "unexpected timestamp error was not rejected at its first multiplier")
    else:
        raise DriverError("retention timestamp probe accepted an unexpected error")
    print(compact({"selftest": "retention_timestamp_unexpected_error_refused",
                   "verdict": "pass"}))

    class FlashbackConnection(RetentionProbeConnection):
        def __init__(self, errors):
            super().__init__(None)
            self.errors = iter(errors)
            self.disabled = 0

        def execute(self, sql, binds=()):
            if "TIMESTAMP_TO_SCN" in sql:
                self.timestamp_seconds.append(binds[0])
                self.row = (9000 - len(self.timestamp_seconds),)
                return self
            if "SELECT COUNT(*) FROM W4_RIG.W4_RUNS" in sql:
                error = next(self.errors)
                if error:
                    raise RuntimeError(error)
                self.row = (0,)
                return self
            if "DBMS_FLASHBACK.DISABLE" in sql:
                self.disabled += 1
            return super().execute(sql, binds)

    definition_error = "ORA-01466: unable to read data - table definition has changed"
    connection = FlashbackConnection([definition_error] * 5)
    try:
        probe_expired_retention_scn(connection)
    except EnvironmentSkip as exc:
        reason = exc.reason
        require(reason["code"] == RETENTION_SOURCE_SKIP and len(reason["candidates"]) == 5
                and connection.disabled == 5 and "scn_a" not in reason,
                "table definition errors were promoted into retention proof")
    else:
        raise DriverError("ORA-01466 incorrectly produced retention proof")
    case = next(case for case in load_cases() if case.get("runtime_retention_probe"))
    row = environment_skip_row(case, "stdio", "free23", reason)
    require(row["actual"] is None and row["verdict"] == "skip"
            and run_verdict([row]) == "skip"
            and summary_table([row])["oracle_diff"]["stdio"] == {"pass": 0, "fail": 0, "skip": 1},
            "declared environment skip was counted as a pass")
    require(run_verdict([row, {"case_id": "planted", "verdict": "fail"}]) == "fail",
            "a declared skip must never hide a failed case")
    directory = ROOT / "target/e2e/w4/selftest"
    directory.mkdir(parents=True, exist_ok=True)
    results_path = directory / "retention-skip-results.json"
    summary_path = directory / "retention-skip-summary.md"
    output_path = directory / "retention-skip-output.txt"
    results_path.write_text(compact({"verdict": "skip", "cases": [row]}))
    summary_path.write_text("")
    output_path.write_text("")
    ci_summary(results_path, summary_path, output_path)
    require(output_path.read_text() == "verdict=skip\n"
            and "SKIP" in summary_path.read_text() and "| stdio | 0 | 0 | 1 |" in summary_path.read_text(),
            "CI did not declare skipped disposition and separate skip count")
    for label, operation in (
            ("undeclared_skip", lambda: environment_skip_row(
                {**case, "environment_skips": []}, "stdio", "free23", reason)),
            ("wrong_skip_evidence", lambda: environment_skip_row(
                case, "stdio", "free23", {**reason, "candidates": [{"external_error": "ORA-01555"}]})),
            ("skip_cannot_claim_pass", lambda: ci_summary(
                results_path, summary_path, output_path))):
        if label == "skip_cannot_claim_pass":
            results_path.write_text(compact({"verdict": "pass", "cases": [row]}))
        try:
            operation()
        except DriverError:
            pass
        else:
            raise DriverError(f"retention selftest accepted {label}")
    require(probe_expired_retention_scn(FlashbackConnection(
        [definition_error, "ORA-01555: snapshot too old"]))["external_error"].startswith("ORA-01555"),
        "a later genuine retention error did not win over a definition error")
    for errors in ([None] * 5, [definition_error, None, None, None, None],
                   ["ORA-00942: table or view does not exist"]):
        try:
            probe_expired_retention_scn(FlashbackConnection(errors))
        except EnvironmentSkip:
            raise DriverError("readable or unexpectedly failing source was incorrectly skipped")
        except DriverError:
            pass
        else:
            raise DriverError("non-expired or unexpectedly failing source produced retention proof")
    print(compact({"selftest": "retention_definition_age_declared_skip_and_negatives", "verdict": "pass"}))

    class MissingTimestampHistory(RetentionProbeConnection):
        def execute(self, sql, binds=()):
            if "TIMESTAMP_TO_SCN" in sql:
                self.timestamp_seconds.append(binds[0])
                raise RuntimeError(self.timestamp_error)
            return super().execute(sql, binds)

    for code in ("ORA-08180", "ORA-08186"):
        for connection in (MissingTimestampHistory(code), FlashbackConnection([code] * 5)):
            try:
                probe_expired_retention_scn(connection)
            except EnvironmentSkip as exc:
                history_reason = exc.reason
            else:
                raise DriverError(f"{code} missing history became retention proof")
            require(history_reason["code"] == RETENTION_HISTORY_SKIP
                    and connection.timestamp_seconds == [200, 400, 800, 1600, 3200],
                    "missing history did not exhaust all multipliers")
            history_row = environment_skip_row(case, "stdio", "free23", history_reason)
            require(history_row["actual"] is None and run_verdict([history_row]) == "skip",
                    "history skip was promoted to a pass")
            # The following case remains present; skip does not short-circuit the lane.
            following = {"case_id": "rel012_i28_order_alias", "verdict": "pass"}
            require(run_verdict([history_row, following]) == "skip",
                    "retention skip prevented later lane results")
            summary_path.write_text("")
            output_path.write_text("")
            following["transport"] = "stdio"
            results_path.write_text(compact({"verdict": "skip", "cases": [history_row, following]}))
            ci_summary(results_path, summary_path, output_path)
            require("| stdio | 1 | 0 | 1 |" in summary_path.read_text(),
                    "CI lost the following case or counted history skip as pass")
            for invalid in ({**history_reason, "candidates": history_reason["candidates"][:4]},
                            {**history_reason, "scn_a": 9000},
                            {**history_reason, "candidates": [
                                {**item, "external_error": "ORA-01555"}
                                for item in history_reason["candidates"]]}):
                try:
                    environment_skip_row(case, "stdio", "free23", invalid)
                except DriverError:
                    pass
                else:
                    raise DriverError("invalid history evidence was accepted")
        require(probe_expired_retention_scn(FlashbackConnection(
            [code, "ORA-01555: snapshot too old"]))["external_error"].startswith("ORA-01555"),
            "unavailable snapshot prevented a later genuine retention proof")
        print(compact({"selftest": f"retention_{code}_history_skip_not_proof", "verdict": "pass"}))
    mixed = FlashbackConnection([definition_error, "ORA-08180", definition_error,
                                "ORA-08186", definition_error])
    try:
        probe_expired_retention_scn(mixed)
    except EnvironmentSkip as exc:
        require(exc.reason["code"] == RETENTION_HISTORY_SKIP and mixed.disabled == 5,
                "mixed unavailable candidates lost their history evidence or cleanup")
        environment_skip_row(case, "stdio", "free23", exc.reason)
    else:
        raise DriverError("mixed unavailable candidates produced proof")
    for errors in (["ORA-08180", None, None, None, None], ["ORA-08180", "ORA-00942"]):
        try:
            probe_expired_retention_scn(FlashbackConnection(errors))
        except EnvironmentSkip:
            raise DriverError("history skip hid a readable or unexpected candidate")
        except DriverError:
            pass
        else:
            raise DriverError("history errors produced false retention proof")
    class DisableFails(FlashbackConnection):
        def execute(self, sql, binds=()):
            if "DBMS_FLASHBACK.DISABLE" in sql:
                raise RuntimeError("ORA-03113")
            return super().execute(sql, binds)
    try:
        probe_expired_retention_scn(DisableFails(["ORA-08180"]))
    except EnvironmentSkip:
        raise DriverError("history skip hid failed flashback cleanup")
    except DriverError as exc:
        require("could not disable flashback" in str(exc), "cleanup failure lost its cause")
    else:
        raise DriverError("failed flashback disable was accepted")



def awr_attestation_config_selftest():
    import tomllib
    path = ROOT / "target/e2e/w4/selftest/awr-attestation-profiles.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    write_lab_config(path, "free23", "localhost:1523/FREEPDB1", 7070)
    profiles = tomllib.loads(path.read_text())["profiles"]
    licensed = next(profile for profile in profiles if profile["name"] == "free23_licensed")
    require(licensed.get("diagnostics_pack_licensed") is False,
            "generated profile silently attested to a Diagnostics Pack licence")
    write_lab_config(path, "free23", "localhost:1523/FREEPDB1", 7070,
                     diagnostics_pack_licensed=True)
    profiles = tomllib.loads(path.read_text())["profiles"]
    require(next(profile for profile in profiles if profile["name"] == "free23_licensed")
            .get("diagnostics_pack_licensed") is True
            and all(profile.get("diagnostics_pack_licensed", False) is False
                    for profile in profiles if profile["name"] != "free23_licensed"),
            "explicit attestation was lost or leaked into unlicensed profiles")
    print(compact({"selftest": "awr_profile_attestation_is_explicit", "verdict": "pass"}))


def awr_unattested_probe_selftest():
    class NoOracle:
        def cursor(self):
            raise DriverError("unattested AWR probe reached Oracle")
    try:
        probe_awr_environment(NoOracle())
    except EnvironmentSkip as exc:
        reason = exc.reason
    else:
        raise DriverError("unattested AWR case was treated as available")
    require(reason["code"] == "AWR_LICENSE_NOT_ATTESTED"
            and reason.get("diagnostics_pack_licensed") is False,
            "unattested AWR skip lost its exact attestation evidence")
    case = next(case for case in load_cases() if case.get("runtime_awr_probe"))
    row = environment_skip_row(case, "stdio", "free23", reason)
    require(row["actual"] is None and row["verdict"] == "skip"
            and run_verdict([row, {"case_id": "following", "verdict": "pass"}]) == "skip"
            and run_verdict([row, {"case_id": "failed", "verdict": "fail"}]) == "fail",
            "unattested AWR was counted as a pass or hid a failure")
    for value in (True, 0, None):
        try:
            verify_awr_skip_evidence({**reason, "diagnostics_pack_licensed": value})
        except DriverError:
            pass
        else:
            raise DriverError("unattested AWR skip accepted contradictory evidence")
    print(compact({"selftest": "awr_unattested_skips_before_any_oracle_probe", "verdict": "pass"}))


def awr_environment_selftest():
    class AwrConnection:
        """Unit-only catalog responses; real Oracle is proved separately."""
        def __init__(self, setting="DIAGNOSTIC+TUNING", snapshots=2, history=3, points=1, error=None):
            self.setting, self.snapshots, self.history, self.points = setting, snapshots, history, points
            self.error = error
            self.queries = []
        def cursor(self):
            return self
        def execute(self, sql, binds=()):
            self.queries.append(sql)
            if self.error:
                raise DriverError(self.error)
            if "v$parameter" in sql:
                self.row = (self.setting,)
            elif sql == "SELECT COUNT(*) FROM DBA_HIST_SNAPSHOT":
                self.row = (self.snapshots,)
            elif sql == "SELECT COUNT(*) FROM DBA_HIST_SQLSTAT":
                self.row = (self.history,)
            elif sql.startswith("SELECT sql_id FROM"):
                self.row = ("123456789abcd",)
            else:
                self.row = (self.points,)
            return self
        def fetchone(self):
            return self.row
    case = next(case for case in load_cases() if case.get("runtime_awr_probe"))
    for code, connection in (
            ("AWR_PACK_NOT_ENABLED", AwrConnection(setting="NONE")),
            ("AWR_NO_SNAPSHOTS", AwrConnection(snapshots=0)),
            ("AWR_NO_SQL_HISTORY", AwrConnection(history=0)),
            ("AWR_TOP_SQL_HAS_NO_PLAN_HISTORY", AwrConnection(points=0)),
            ("AWR_CATALOG_UNAVAILABLE", AwrConnection(error="ORA-00942: table or view does not exist"))):
        try:
            probe_awr_environment(connection, diagnostics_pack_licensed=True)
        except EnvironmentSkip as exc:
            require(exc.reason["code"] == code, "wrong typed AWR environment reason")
            row = environment_skip_row(case, "stdio", "free23", exc.reason)
            require(row["verdict"] == "skip" and row["actual"] is None
                    and run_verdict([row]) == "skip", "AWR absence was counted as a positive pass")
            require(run_verdict([row, {"case_id": "planted", "verdict": "fail"}]) == "fail",
                    "AWR skip masked a failed case")
            try:
                environment_skip_row({**case, "environment_skips": []}, "stdio", "free23", exc.reason)
            except DriverError:
                pass
            else:
                raise DriverError("undeclared AWR skip accepted")
        else:
            raise DriverError("AWR absence was reported as available")
        if code == "AWR_PACK_NOT_ENABLED":
            require(len(connection.queries) == 1, "disabled pack caused an AWR history read")
        require(not any("DBMS_WORKLOAD_REPOSITORY" in q for q in connection.queries),
                "AWR probe created an unapproved snapshot")
    available = probe_awr_environment(AwrConnection(), diagnostics_pack_licensed=True)
    require(available["snapshot_count"] == 2 and available["plan_point_count"] == 1,
            "real available history must retain the positive case")
    for error in ("ORA-03113: end-of-file on communication channel", "ORA-00600: internal error"):
        try:
            probe_awr_environment(AwrConnection(error=error), diagnostics_pack_licensed=True)
        except EnvironmentSkip:
            raise DriverError("unexpected AWR failure was hidden as an environment skip")
        except DriverError:
            pass
        else:
            raise DriverError("unexpected AWR failure accepted")
    for reason in (
            {"code": "AWR_NO_SNAPSHOTS", "pack_setting": "DIAGNOSTIC", "snapshot_count": 1},
            {"code": "AWR_PACK_NOT_ENABLED", "pack_setting": "DIAGNOSTIC"},
            {"code": "AWR_CATALOG_UNAVAILABLE", "catalog": "DBA_HIST_SNAPSHOT", "external_error": "ORA-03113"}):
        try:
            verify_awr_skip_evidence(reason)
        except DriverError:
            pass
        else:
            raise DriverError("AWR skip accepted contradictory evidence")
    print(compact({"selftest": "awr_declared_environment_skips_preserve_positive_and_failures", "verdict": "pass"}))


def failed_results_selftest():
    global ROOT, _run_lane
    original_root, original_runner = ROOT, _run_lane
    ROOT = ROOT / "target/e2e/w4/selftest/red-results-source"
    ROOT.mkdir(parents=True, exist_ok=True)
    base = ROOT / "target/e2e/w4/free23"
    args = argparse.Namespace(lane="free23", binary_source_sha="1" * 40, cargo_test_log=[])
    try:
        for stage in ("startup", "case", "cleanup", "interrupt"):
            persist_run_results(base, {"verdict": "pass", "cases": [{"case_id": "old", "verdict": "pass"}]})
            def fail_runner(args, output):
                primed = json.loads((base / "results.json").read_text())
                require(primed["verdict"] == "fail" and primed["cases"] == []
                        and primed["checkout_sha"]
                        and primed["binary_source_sha"] == args.binary_source_sha,
                        "run did not invalidate stale pass with current source before startup")
                require((base / "cases.jsonl").read_text() == "",
                        "run did not invalidate stale JSONL before startup")
                if stage != "startup":
                    output["capabilities"] = ["version:23"]
                    output["cases"].append({"case_id": "current", "tool": "oracle_query", "lane": "free23",
                                            "transport": "stdio", "verdict": "fail"})
                if stage == "interrupt":
                    raise KeyboardInterrupt()
                raise DriverError("planted " + stage + " failure")
            _run_lane = fail_runner
            try:
                run_lane(args)
            except (DriverError, KeyboardInterrupt):
                pass
            else:
                raise DriverError("failed run returned success")
            current = json.loads((base / "results.json").read_text())
            require(current["verdict"] == "fail" and current["checkout_sha"]
                    and current["binary_source_sha"] == args.binary_source_sha
                    and "run_failure" in current and not any(r["case_id"] == "old" for r in current["cases"]),
                    "current failure did not replace stale passing results")
            require((stage == "startup" and current["cases"] == [])
                    or (stage != "startup" and current["cases"]
                        and current["cases"][0]["case_id"] == "current"),
                    "failed results lost completed case evidence")
            require([json.loads(line) for line in (base / "cases.jsonl").read_text().splitlines()]
                    == current["cases"], "failed JSONL differs from current failed results")
        summary, output_file = base / "summary.md", base / "output.txt"
        summary.write_text(""); output_file.write_text("")
        try:
            ci_summary(base / "results.json", summary, output_file)
        except DriverError:
            pass
        else:
            raise DriverError("CI accepted failed results")
        require(output_file.read_text() == "verdict=fail\n" and "FAIL" in summary.read_text()
                and "| stdio | 0 | 1 | 0 |" in summary.read_text(),
                "CI did not record an honest failed disposition and failed count")
    finally:
        ROOT, _run_lane = original_root, original_runner
    print(compact({"selftest": "current_failed_results_persist_before_nonzero_exit", "verdict": "pass"}))


def independent_step_reread_selftest():
    """Unit-only verifier responses; the live matrix proves actual Oracle state."""
    events = []
    sql = "SELECT ID FROM W4_UNIT_STATE"
    case = {"case_id": "w4_selftest_step_reread", "level": "READ_WRITE", "requires": [],
            "call": {"arguments": {}}, "steps": [
                {"tool": "oracle_execute", "arguments": {"sql": "UPDATE W4_UNIT_STATE SET ID=1"},
                 "expect": {"json_subset": {"committed": True}}},
                {"db_reread": [{"sql": sql, "rows": [[1]]}]}]}
    class UnitClient:
        def rpc(self, method, params):
            events.append("tool_reply")
            return {"jsonrpc": "2.0", "id": 1, "result": {
                "content": [], "isError": False, "structuredContent": {"committed": True}}}
    class UnitConnection:
        def __init__(self, value=1, error=False):
            self.value, self.error = value, error
        def cursor(self):
            return self
        def execute(self, query):
            require(query == sql, "step reread submitted the wrong independent SQL")
            events.append("independent_read")
            if self.error:
                raise RuntimeError("unit catalog read failed")
            return self
        def fetchall(self):
            return [(self.value,)]
    def observe(connection, row):
        events.clear()
        return run_steps(UnitClient(), case, row, Path("unused"), Path("unused"), {}, connection)
    validate_steps(case)
    row = {}
    observe(UnitConnection(), row)
    require(events == ["tool_reply", "independent_read"]
            and row["steps"][1]["db_reread_actual"] == [[[1]]],
            "step reread did not independently observe state immediately after the tool reply")
    row = {}
    try:
        observe(UnitConnection(value=2), row)
    except DriverError as exc:
        require("independent DB re-read differed" in str(exc)
                and row["steps"][1]["db_reread_actual"] == [[[2]]],
                "failed step reread lost its actual independent rows")
    else:
        raise DriverError("step reread accepted wrong committed state")
    try:
        observe(UnitConnection(error=True), {})
    except RuntimeError as exc:
        require(str(exc) == "unit catalog read failed", "step reread hid its database failure")
    else:
        raise DriverError("step reread accepted a failed database read")
    for reads in ([], [{}], [{"sql": "UPDATE T SET ID=1", "rows": []}],
                  [{"sql": sql, "rows": "not rows"}], [{"sql": sql, "rows": []}] * 9):
        try:
            validate_steps({**case, "steps": [{"db_reread": reads}]})
        except DriverError:
            pass
        else:
            raise DriverError("step reread accepted malformed or non-read work")
    for steps in (case["steps"][:1],
                  [case["steps"][0], {"wait_level": "READ_WRITE", "deadline_seconds": 1},
                   case["steps"][1]]):
        try:
            validate_steps({**case, "steps": steps})
        except DriverError as exc:
            require("immediate independent db_reread" in str(exc),
                    "mutating step failed for an unrelated validation reason")
        else:
            raise DriverError("mutating step accepted a missing or delayed independent reread")
    print(compact({"selftest": "independent_rows_after_mutating_steps", "verdict": "pass"}))


def level_expiry_audit_selftest():
    case = next(case for case in load_cases()
                if case["case_id"] == "w4_set_session_level_ttl_expiry_returns_readonly")
    expected = case["audit_expect"]
    sql_hash = "sha256:" + hashlib.sha256(case["call"]["arguments"]["sql"].encode()).hexdigest()
    records = [dict(expected[0]), {**expected[1], "sql_sha256": sql_hash,
                                 "signature": "unit-test-signature", "key_id": "unit-test-key"}]
    reply = {"result": {"structuredContent": {"statement_outcome": "not_started"}}}
    verify_level_expiry_audit(case, reply, records, True)
    for wrong in (records[:1], records + [records[1]], list(reversed(records)),
                  [records[0], {**records[1], "decision": "ALLOWED"}],
                  [records[0], {**records[1], "failure": {"error_class": "INTERNAL"}}],
                  [records[0], {**records[1], "sql_sha256": "sha256:wrong"}],
                  [records[0], {**records[1], "signature": None}],
                  [records[0], {**records[1], "key_id": None}]):
        try:
            verify_level_expiry_audit(case, reply, wrong, True)
        except DriverError:
            pass
        else:
            raise DriverError("TTL audit accepted missing, duplicate, wrong or unsigned evidence")
    for verified, wrong_reply in ((False, reply),
                                   (True, {"result": {"structuredContent": {
                                       "statement_outcome": "outcome_unknown"}}})):
        try:
            verify_level_expiry_audit(case, wrong_reply, records, verified)
        except DriverError:
            pass
        else:
            raise DriverError("TTL audit accepted an unverified chain or uncertain execution")
    print(compact({"selftest": "ttl_expiry_exact_signed_refusal_not_started", "verdict": "pass"}))


def json_subset_refusal_selftest():
    """Verifier regressions only; live runtime behavior is exercised separately."""
    def rejected(label, operation):
        try:
            operation()
        except DriverError:
            return
        raise DriverError(f"JSON refusal verifier accepted planted {label}")

    cases = {case["case_id"]: case for case in load_cases()}
    for case_id in ("w4_runtime_issue47_killed_session_dml_not_replayed",
                    "w4_runtime_issue50_session_busy",
                    "w4_query_default_call_udf_refused_no_execution",
                    "w4_query_cte_impure_body_refused"):
        case = cases[case_id]
        expected = case["expect"]
        structured = {"isError": True, "next_steps": ["inspect the current session before retrying"], **expected["json_subset"]}
        reply = {"jsonrpc": "2.0", "id": 1, "result": {
            "content": [], "isError": True, "structuredContent": structured}}
        verify_expect_shape(expected)
        verify_envelope(reply)
        verify_expect(expected, reply)
        rejected("success_instead_of_refusal", lambda: verify_expect(
            expected, {**reply, "result": {**reply["result"], "isError": False}}))
        rejected("refusal_instead_of_success", lambda: verify_expect(
            {"json_subset": {"rows": [[1]]}},
            {**reply, "result": {**reply["result"],
                                 "structuredContent": {**structured, "rows": [[1]]}}}))
        for key, value in expected["json_subset"].items():
            wrong = {**structured, key: False if value is True else "wrong"}
            rejected(f"wrong_{key}", lambda: verify_expect(
                expected, {**reply, "result": {**reply["result"], "structuredContent": wrong}}))
            missing = {name: item for name, item in structured.items() if name != key}
            rejected(f"missing_{key}", lambda: verify_expect(
                expected, {**reply, "result": {**reply["result"], "structuredContent": missing}}))
        step_case = {"case_id": "w4_json_refusal_step", "requires": [],
                     "expect": {"error_class": "INVALID_ARGUMENTS"},
                     "steps": [{"tool": case["tool"], "expect": expected}]}
        for refusal_case in (case, step_case):
            require(coverage_status({case["tool"]: {}}, [refusal_case])["missing_positive"]
                    == [case["tool"]], "JSON refusal counted as positive tool coverage")
        if "vsql_absent_marker" in case["call"]:
            validate_case(case, "selftest")
            rejected("success_shaped_marker_case", lambda: validate_case(
                {**case, "expect": {"json_subset": {"rows": []}}}, "selftest"))
            rejected("marker_without_privilege_probe", lambda: validate_case(
                {**case, "requires": []}, "selftest"))
    for subset in ({"error_class": ""}, {"error_class": None},
                   {"error_class": "SESSION_BUSY", "isError": False}, {"isError": True}):
        rejected("invalid_refusal_expectation", lambda: verify_expect_shape({"json_subset": subset}))
    print(compact({"selftest": "json_subset_exact_typed_refusal_and_no_positive_coverage",
                   "verdict": "pass"}))


def killed_dml_audit_selftest():
    """Unit audit transcripts, not a substitute for live killed-session proof."""
    case = next(case for case in load_cases()
                if case["case_id"] == "w4_runtime_issue47_killed_session_dml_not_replayed")
    expected, prefix = case["audit_expect"], case["audit_optional_prefix"]
    probe = prefix["record"]
    cold = [probe, *expected]
    verify_audit(expected, cold, True, prefix)
    verify_audit(expected, expected, True, prefix)
    planted = {
        "duplicate_probe": [probe, probe, *expected],
        "wrong_probe_reason": [{**probe, "failure": {"error_class": "CONNECTION_FAILED"}}, *expected],
        "wrong_probe_outcome": [{**probe, "outcome": "SUCCEEDED"}, *expected],
        "late_probe": [expected[0], probe, *expected[1:]],
        "missing_query_pending": [probe, *expected[1:]],
        "missing_query_success": [probe, expected[0]],
        "shutdown_outside_statement_window": [*cold, {"tool": "lane_lifecycle", "decision": "ALLOWED", "outcome": "UNKNOWN_DISCARDED"}],
        "duplicate_baseline_execution": [probe, expected[0], expected[1], expected[1]],
        "unexpected_mutation_pending": [*cold, {"tool": "oracle_execute", "decision": "ALLOWED", "outcome": "PENDING"}],
        "unexpected_mutation_success": [*cold, {"tool": "oracle_execute", "decision": "ALLOWED", "outcome": "SUCCEEDED"}],
        "unknown_extra_audit": [*cold, {"tool": "unexpected", "decision": "ALLOWED", "outcome": "FAILED"}],
    }
    for label, records in planted.items():
        try:
            verify_audit(expected, records, True, prefix)
        except DriverError:
            pass
        else:
            raise DriverError(f"killed-DML audit accepted planted {label}")
    for change in ({"max_count": 2}, {"reason": ""},
                   {"record": {**probe, "tool": "oracle_execute"}}):
        try:
            validate_case({**case, "audit_optional_prefix": {**prefix, **change}}, "selftest")
        except DriverError:
            pass
        else:
            raise DriverError("killed-DML audit accepted a broadened prefix declaration")
    try:
        verify_audit(expected, cold, False, prefix)
    except DriverError:
        pass
    else:
        raise DriverError("killed-DML audit accepted an unverified chain")
    print(compact({"selftest": "killed_dml_exact_audits_bounded_scn_probe_and_no_replay", "verdict": "pass"}))


def cross_dictionary_grant_selftest():
    run_id = "W41234ABCDEF"
    cross = "W4X_" + run_id
    limited = limited_name(run_id)
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "profiles.toml"
        write_lab_config(path, "free23", "localhost:1523/FREEPDB1", 7070,
                         owner="W4O_" + run_id, cross=cross)
        profiles = {p["name"]: p for p in tomllib.loads(path.read_text())["profiles"]}
    for suffix in ("cross_rw", "cross_rw_no_dictionary", "cross_rw_strict", "cross_security", "cross_security_strict"):
        profile = profiles["free23_" + suffix]
        username, credential = ((cross, "W4_CROSS_PASSWORD") if suffix == "cross_rw"
                                else (limited, "W4_LIMITED_PASSWORD"))
        require((profile["username"], profile["credential_ref"]) == (username, "env:" + credential),
                f"{suffix} must use its designated fixture identity")
    for variant, expected in (("synthetic_cross_rw", cross), ("synthetic_cross_rw_no_dictionary", limited)):
        case = expand_case({"profile_variant": variant, "db_reread": ["${cross}"]}, run_id, "stdio")
        require(case["db_reread"] == [expected], "privilege reread must inspect the served identity")


def flashback_grant_selftest():
    positive = {"flashback_grant_owner": True}
    owner = "W4O_W41234ABCDEF"
    for outcome in ("pass", "failed_row", "exception", "interrupt", "grant_failure"):
        events = []
        def change_grant(lane, settings, name, granted):
            require(lane == "free23" and settings == {} and name == owner,
                    "case grant targeted the wrong principal")
            events.append("grant" if granted else "revoke")
            if granted and outcome == "grant_failure":
                raise DriverError("grant failed after sending DDL")
        try:
            with case_flashback_grant(positive, "free23", {}, owner, change_grant):
                require(events == ["grant"], "case must start after its grant")
                events.append("case_setup")
                if outcome == "exception":
                    raise DriverError("case setup/execution failed")
                if outcome == "interrupt":
                    raise KeyboardInterrupt()
                events.append(outcome)
        except (DriverError, KeyboardInterrupt):
            require(outcome in {"exception", "interrupt", "grant_failure"},
                    "unexpected case-scope failure")
        else:
            require(outcome in {"pass", "failed_row"}, "case exception was swallowed")
        expected = (["grant", "revoke"] if outcome == "grant_failure" else
                    ["grant", "case_setup", "revoke"] if outcome in {"exception", "interrupt"} else
                    ["grant", "case_setup", outcome, "revoke"])
        require(events == expected, "case did not revoke its grant on every exit path")
    events = []
    def revoke_fails(lane, settings, name, granted):
        events.append("grant" if granted else "revoke")
        if not granted:
            raise DriverError("revoke failed")
    try:
        with case_flashback_grant(positive, "free23", {}, owner, revoke_fails):
            events.append("case")
        events.append("next_case")
    except DriverError:
        pass
    require(events == ["grant", "case", "revoke"],
            "a revoke failure must stop the lane before the next case")
    events = []
    with case_flashback_grant({}, "free23", {}, owner,
                              lambda *args: events.append("unexpected privilege change")):
        events.append("no_grant_case")
    require(events == ["no_grant_case"], "negative cases must never change the grant")
    print(compact({"selftest": "flashback_grant_case_scope_all_exit_paths", "verdict": "pass"}))


def release_schedule_selftest():
    require(expand_case("${http_transport}", "W41234ABCDEF", "stdio", "free23") is False
            and expand_case("${http_transport}", "W41234ABCDEF", "http", "free23") is True,
            "capability expectation must preserve the exact transport boolean")
    try:
        plsql_project_path("SYSTEM", "stdio", "free23")
    except DriverError:
        pass
    else:
        raise DriverError("PL/SQL source preparation accepted a foreign identity")
    cases = load_cases()
    for case in cases:
        if case.get("profile_variant") != "synthetic_owner_compile":
            continue
        for level in ("READ_ONLY", "READ_WRITE", "ADMIN"):
            try:
                validate_case({**case, "level": level}, "selftest")
            except DriverError:
                pass
            else:
                raise DriverError("compile-only identity accepted an unrelated operating level")
    checkpoint_cases = [case for case in cases if any(
        step.get("tool") == "oracle_checkpoint" for step in case.get("steps", []))]
    require(checkpoint_cases and not coverage_status({"oracle_checkpoint": {}}, checkpoint_cases)["missing_positive"],
            "asserted checkpoint steps must count as actual positive scenarios")
    for expectation in ({"error_class": "INVALID_ARGUMENTS"}, {"error_classes": ["INVALID_ARGUMENTS"]}):
        planted = {"case_id": "w4_planted_refusal", "tool": "oracle_query", "requires": [],
                   "expect": expectation, "steps": [{"tool": "oracle_checkpoint", "expect": expectation}]}
        require(coverage_status({"oracle_checkpoint": {}}, [planted])["missing_positive"] == ["oracle_checkpoint"],
                "refusal-only steps must never become positive coverage")
    good_catalog = {"result": {"structuredContent": {"row_counts": [
        {"row_set": "ALL_OBJECTS", "row_count": 1},
        {"row_set": "ALL_TAB_COLUMNS", "row_count": 1}]}}}
    verify_positive_catalog_rows(good_catalog)
    for rows in ([], [{"row_set": "ALL_OBJECTS", "row_count": 1}],
                 [{"row_set": "ALL_OBJECTS", "row_count": 0},
                  {"row_set": "ALL_TAB_COLUMNS", "row_count": 1}]):
        try:
            verify_positive_catalog_rows({"result": {"structuredContent": {"row_counts": rows}}})
        except DriverError:
            pass
        else:
            raise DriverError("empty catalog extraction accepted as positive coverage")
    try:
        lock_fixture_statistics(None, "SYSTEM")
    except DriverError:
        pass
    else:
        raise DriverError("statistics isolation accepted a foreign schema")
    cases = load_cases()
    release = json.loads(RELEASE_MANIFEST.read_text())
    for transport in ("stdio", "http"):
        required = manifest_required("free23", transport, {"version:23", "priv:SELECT_V_SQL"})
        verify_manifest_schedule(cases, release, required, transport)
        try:
            verify_manifest_schedule([case for case in cases if case["case_id"] != "rel012_i34_derived"],
                                     release, required, transport)
        except DriverError as exc:
            require("rel012_i34_derived" in str(exc), "missing scheduled case must be named")
        else:
            raise DriverError("missing release scenario was accepted")
    mapped = {"cases": [{"case_id": "w4_query_cte_read", "test_id": "w4_query_cte",
                         "verdict": "fail"},
                        {"case_id": "unrelated", "test_id": "w4_query_cte", "verdict": "pass"}]}
    map_live_manifest_case_ids(mapped, release, {"rel012_i34_cte"})
    require(mapped["cases"][0]["case_id"] == "rel012_i34_cte"
            and mapped["cases"][0]["verdict"] == "fail"
            and mapped["cases"][1]["case_id"] == "unrelated",
            "manifest normalization must preserve failures and reject undeclared identities")
    duplicate = {"cases": [
        {"case_id": "w4_connection_info_effective_access_readonly_pinned",
         "test_id": "w4_connection_info_effective_access_readonly_pinned",
         "lane": "free23", "transport": "stdio", "verdict": "pass"},
        {"case_id": "rel012_i44_effective_access",
         "test_id": "w4_connection_info_effective_access_readonly_pinned",
         "lane": "free23", "transport": "stdio", "verdict": "fail"},
        {"case_id": "w4_connection_info_effective_access_readonly_pinned",
         "test_id": "w4_connection_info_effective_access_readonly_pinned",
         "lane": "free23", "transport": "http", "verdict": "pass"}]}
    map_live_manifest_case_ids(duplicate, release, {"rel012_i44_effective_access"})
    require(duplicate["cases"][0]["case_id"]
            == "w4_connection_info_effective_access_readonly_pinned"
            and duplicate["cases"][1]["verdict"] == "fail"
            and duplicate["cases"][2]["case_id"] == "rel012_i44_effective_access",
            "canonical identity must preserve its red case and remain transport specific")
    require(not map_live_manifest_case_ids(duplicate, release, {"rel012_i44_effective_access"}),
            "manifest normalization must be idempotent")
    commands = manifest_unit_commands(release)
    require(len(commands) == 8 and all("--exact" in command and "-p" in command
                                      for _, command in commands),
            "all eight governed unit cases need scoped exact test execution")
    name = commands[0][0]
    good = f"test {name} ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;"
    verify_manifest_unit_result(name, 0, good)
    for exit_code, text in ((1, good), (0, "test result: ok. 0 passed; 0 failed; 0 ignored;"),
                            (0, good.replace("... ok", "... ignored")),
                            (0, good.replace(name, "unrelated::test"))):
        try:
            verify_manifest_unit_result(name, exit_code, text)
        except DriverError:
            pass
        else:
            raise DriverError("unexecuted, ignored, wrong or failed unit evidence accepted")
    phases = [{"expected_phase": phase, "actual_phase": phase, "canary_leak": False}
              for phase in ("AuthTtc", "Tcp", "Wallet")]
    require(doctor_phase_observations_valid(0, phases), "valid doctor observations rejected")
    for exit_code, observations in ((1, phases), (0, phases[:2]), (0, phases + phases[:1]),
                                   (0, [{**phases[0], "canary_leak": True}] + phases[1:]),
                                   (0, [{**phases[0], "actual_phase": "Tcp"}] + phases[1:])):
        require(not doctor_phase_observations_valid(exit_code, observations),
                "incomplete or incorrect doctor phase proof accepted")
    certificate = {"audit_entry_hash": "hash", "masked_columns": ["LABEL"]}
    reply = {"result": {"structuredContent": {"mask_certificate": certificate}}}
    record = {"tool": "oracle_sample_rows", "outcome": "SUCCEEDED", "entry_hash": "hash",
              "result_masking": {"masked_columns": ["LABEL"]}}
    verify_mask_audit_binding(reply, [record], True)
    for records, verified in (([record], False), ([record, record], True),
                              ([{**record, "entry_hash": "other"}], True),
                              ([{**record, "result_masking": {}}], True)):
        try:
            verify_mask_audit_binding(reply, records, verified)
        except DriverError:
            pass
        else:
            raise DriverError("invalid mask audit binding accepted")
    queue_case = next(case for case in cases if case["case_id"] == "rel012_i50_queued_budget")
    first, second = freshen_vsql_marker(queue_case), freshen_vsql_marker(queue_case)
    for key in ("hold_marker", "expired_marker"):
        require(first["call"]["queued_read"][key] != second["call"]["queued_read"][key],
                "queued read reused a SQL marker across runs")
    print(compact({"selftest": "release_schedule_and_proof_negatives", "verdict": "pass"}))


def grant_step_selftest():
    """New W13 step kinds: lifecycle barrier, OAuth narrowing and confined kill validation."""
    digest = "ab" * 32
    other = {"scope_digest": "cd" * 32, "state": "revoked"}
    require(grant_state_reached({"grants": [other, {"scope_digest": digest, "state": "expired"}]},
                                digest, "expired") is True, "expired grant not recognised")
    require(grant_state_reached({"grants": [{"scope_digest": digest, "state": "active"}]},
                                digest, "expired") is False, "active grant treated as expired")
    for label, structured in (
            ("grant_revoked_instead_of_expired", {"grants": [{"scope_digest": digest, "state": "revoked"}]}),
            ("grant_missing_from_status", {"grants": [other]}),
            ("grant_listed_twice", {"grants": [{"scope_digest": digest, "state": "active"}] * 2}),
            ("grant_status_without_list", {"action": "status"})):
        try:
            grant_state_reached(structured, digest, "expired")
        except DriverError:
            print(compact({"selftest": label, "verdict": "rejected"}))
        else:
            raise DriverError(f"selftest accepted planted {label}")
    base = {"case_id": "w4_request_grant_selftest_steps", "tool": "oracle_execute", "level": "READ_WRITE",
            "profile_variant": "synthetic_owner_rw", "transports": ["http"], "requires": [], "setup": [],
            "steps": [{"tool": "oracle_request_grant", "arguments": {"action": "apply"},
                       "expect": {"json_subset": {"action": "apply"}}, "capture": {"digest": "/scope_digest"}},
                      {"wait_grant_state": {"scope_digest": "${cap:digest}", "state": "expired"},
                       "deadline_seconds": 30},
                      {"tools_listed": ["oracle_execute"]},
                      {"kill_served_sessions": "${owner}"}],
            "call": {"arguments": {}, "oauth_scope": "oracle:read"},
            "expect": {"error_class": "POLICY_DENIED"}, "db_reread": [], "audit_expect": [],
            "on_unsupported": {"error_class": "INVALID_ARGUMENTS"}}
    validate_case(json.loads(json.dumps(base)), "selftest")

    def planted(label, change):
        case = json.loads(json.dumps(base))
        change(case)
        try:
            validate_case(case, "selftest")
        except DriverError:
            print(compact({"selftest": label, "verdict": "rejected"}))
        else:
            raise DriverError(f"selftest accepted planted {label}")

    planted("oauth_scope_on_stdio", lambda c: c.__setitem__("transports", ["stdio", "http"]))
    planted("oauth_scope_unknown", lambda c: c["call"].__setitem__("oauth_scope", "oracle:everything"))
    planted("grant_wait_uncaptured", lambda c: c["steps"][1]["wait_grant_state"].__setitem__(
        "scope_digest", "${cap:other}"))
    planted("grant_wait_active_target", lambda c: c["steps"][1]["wait_grant_state"].__setitem__("state", "active"))
    planted("grant_wait_unbounded", lambda c: c["steps"][1].__setitem__("deadline_seconds", 600))
    planted("kill_foreign_user", lambda c: c["steps"][3].__setitem__("kill_served_sessions", "SYSTEM"))
    planted("kill_outside_grant_case", lambda c: c.__setitem__("case_id", "w4_selftest_kill"))
    planted("policy_profile_foreign_case", lambda c: c.__setitem__("profile_variant", "synthetic_owner_policy"))

    class ScopeStub:
        request_scope = None
        seen = []

        def rpc(self, method, params):
            self.seen.append(self.request_scope)
            return {}

    stub = ScopeStub()
    with oauth_scope(stub, "oracle:read"):
        stub.rpc("tools/call", {})
    stub.rpc("tools/call", {})
    require(stub.seen == ["oracle:read", None], "oauth scope leaked beyond its single request")
    print(compact({"selftest": "w13_grant_steps", "verdict": "pass"}))


def fixture_ddl_selftest():
    """The W13 drift step admits only a run-owned trigger DDL inside a writable grant case."""
    ddl = ("CREATE TRIGGER ${owner}.GO_DRFT_${run_id} BEFORE UPDATE ON ${owner}.GO_DRF_${run_id} "
           "FOR EACH ROW BEGIN :NEW.UPDATED_AT := SYSDATE; END;")
    base = {"case_id": "w4_request_grant_selftest_drift", "tool": "oracle_request_grant", "level": "READ_WRITE",
            "profile_variant": "synthetic_owner_rw", "transports": ["stdio", "http"], "requires": [], "setup": [],
            "steps": [{"fixture_ddl": [{"sql": ddl}]}],
            "call": {"arguments": {"action": "status"}},
            "expect": {"json_subset": {"action": "status"}}, "db_reread": [], "audit_expect": [],
            "on_unsupported": {"error_class": "INVALID_ARGUMENTS"}}
    validate_case(json.loads(json.dumps(base)), "selftest")

    def planted(label, change):
        case = json.loads(json.dumps(base))
        change(case)
        try:
            validate_case(case, "selftest")
        except DriverError:
            print(compact({"selftest": label, "verdict": "rejected"}))
        else:
            raise DriverError(f"selftest accepted planted {label}")

    def sql(text):
        return lambda c: c["steps"][0].__setitem__("fixture_ddl", [{"sql": text}])

    planted("drift_ddl_alter_table", sql("ALTER TABLE ${owner}.GO_DRF_${run_id} ADD (X NUMBER)"))
    planted("drift_ddl_foreign_table", sql(ddl.replace("ON ${owner}.GO_DRF_${run_id}", "ON SCOTT.EMP")))
    # The real target is read after the events; a run-owned name in a comment or the body is no target.
    planted("drift_ddl_line_comment_hides_foreign_table", sql(
        "CREATE TRIGGER ${owner}.GO_DRFT_${run_id} BEFORE UPDATE ON HR.EMPLOYEES FOR EACH ROW BEGIN NULL; "
        "-- ON ${owner}.GO_DRF_${run_id} \nEND;"))
    planted("drift_ddl_block_comment_hides_foreign_table", sql(
        "CREATE TRIGGER ${owner}.GO_DRFT_${run_id} BEFORE UPDATE ON HR.EMPLOYEES /* ON ${owner}.GO_DRF_${run_id} */ "
        "FOR EACH ROW BEGIN NULL; END;"))
    planted("drift_ddl_comment_target", sql(
        "CREATE TRIGGER ${owner}.GO_DRFT_${run_id} BEFORE UPDATE ON /* ${owner}.GO_DRF_${run_id} */ HR.EMPLOYEES "
        "FOR EACH ROW BEGIN NULL; END;"))
    planted("drift_ddl_body_names_owned_table", sql(
        "CREATE TRIGGER ${owner}.GO_DRFT_${run_id} BEFORE UPDATE ON HR.EMPLOYEES FOR EACH ROW BEGIN "
        "UPDATE ${owner}.GO_DRF_${run_id} SET STATUS = 'X' WHERE 1 = 0 AND ' ON ${owner}.GO_DRF_${run_id} ' IS NULL; END;"))
    planted("drift_ddl_quoted_target", sql(ddl.replace("ON ${owner}.GO_DRF_${run_id}", 'ON "HR"."EMPLOYEES"')))
    # Review of de806d72: the body may only assign constants to :NEW columns, and no comment may appear.
    planted("drift_ddl_body_foreign_dml", sql(ddl.replace(
        ":NEW.UPDATED_AT := SYSDATE;", "UPDATE HR.EMPLOYEES SET SALARY = 0;")))
    planted("drift_ddl_body_dynamic_sql", sql(ddl.replace(
        ":NEW.UPDATED_AT := SYSDATE;", "EXECUTE IMMEDIATE 'DROP TABLE X';")))
    planted("drift_ddl_body_extra_statement", sql(ddl.replace(
        ":NEW.UPDATED_AT := SYSDATE;", ":NEW.UPDATED_AT := SYSDATE; DELETE FROM ${owner}.GO_DRF_${run_id};")))
    planted("drift_ddl_body_function_value", sql(ddl.replace(":= SYSDATE;", ":= HR.PKG.F(1);")))
    planted("drift_ddl_comment_cr_line_end", sql(ddl.replace(
        "FOR EACH ROW BEGIN", "FOR EACH ROW -- note\rBEGIN")))
    planted("drift_ddl_block_comment", sql(ddl.replace("FOR EACH ROW BEGIN", "FOR EACH ROW /* x */ BEGIN")))
    planted("drift_ddl_statement_trigger", sql(ddl.replace(" FOR EACH ROW", "")))
    for good in ("CREATE TRIGGER ${owner}.GO_DRFT_${run_id} BEFORE UPDATE ON ${owner}.GO_DRF_${run_id} "
                 "FOR EACH ROW BEGIN :NEW.UPDATED_AT := DATE '2030-01-01'; END;",
                 "CREATE TRIGGER ${owner}.GO_DRFT_${run_id} BEFORE INSERT OR UPDATE ON ${owner}.GO_DRF_${run_id} "
                 "FOR EACH ROW BEGIN :NEW.STATUS := 'DRIFT'; :NEW.TENANT_ID := 7; END;"):
        case = json.loads(json.dumps(base))
        case["steps"][0]["fixture_ddl"] = [{"sql": good}]
        validate_case(case, "selftest")
    planted("drift_ddl_replace_trigger", sql(ddl.replace("CREATE TRIGGER", "CREATE OR REPLACE TRIGGER")))
    planted("drift_ddl_foreign_trigger_owner", sql(ddl.replace("TRIGGER ${owner}.", "TRIGGER SYSTEM.")))
    planted("drift_ddl_outside_grant_case", lambda c: c.__setitem__("case_id", "w4_selftest_drift"))
    planted("drift_ddl_read_only_profile", lambda c: c.__setitem__("profile_variant", "masked"))
    planted("drift_ddl_empty", lambda c: c["steps"][0].__setitem__("fixture_ddl", []))
    planted("drift_ddl_extra_key", lambda c: c["steps"][0].__setitem__("deadline_seconds", 5))
    # W13 fixtures must not outlive their case: a lane-wide before_server setup leaked the
    # cascade FK into every orient case of the run (CI 47240117548).
    planted("w13_fixture_before_server", lambda c: c.update(setup_phase="before_server"))
    planted("w13_read_only_visible_before_server", lambda c: c.update(
        case_id="w4_execute_read_only_visible_without_grant_refused", setup_phase="before_server"))
    print(compact({"selftest": "w13_fixture_ddl_step", "verdict": "pass"}))


def client_request_id_selftest():
    """Requests sent from two threads on one client never share a JSON-RPC id.

    The counter's increment parks each caller at a two-party barrier, so two
    unsynchronized increments would both read the same value and collide every
    time; with the client's id lock the second caller cannot enter, the barrier
    times out, and the ids stay distinct. Deterministic, not a timing lottery.
    """

    class Sink:
        def __init__(self):
            self.frames = []

        def write(self, frame):
            self.frames.append(frame)

        def flush(self):
            pass

    def parked_counter(barrier):
        class Parked(int):
            def __add__(self, other):
                try:
                    barrier.wait(timeout=1)
                except threading.BrokenBarrierError:
                    pass
                return Parked(int(self) + other)
        return Parked(0)

    stdio = StdioClient.__new__(StdioClient)
    stdio.id_lock = threading.Lock()
    stdio.process = types.SimpleNamespace(stdin=Sink())
    http_client = HttpClient.__new__(HttpClient)
    http_client.id_lock = threading.Lock()
    sent = []
    http_client._send = lambda method, path, body, *rest: sent.append(json.loads(body)["id"]) or "open"
    for client, call in ((stdio, lambda: stdio.send_request("tools/call", {"name": "x"})),
                         (http_client, lambda: http_client.send_rpc("tools/call", {"name": "x"}).request_id)):
        client.next_id = parked_counter(threading.Barrier(2))
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            ids = sorted(int(future.result()) for future in [pool.submit(call) for _ in range(2)])
        require(ids == [1, 2], f"concurrent requests on one client got ids {ids}")
    require(sorted(json.loads(frame)["id"] for frame in stdio.process.stdin.frames) == [1, 2]
            and sorted(sent) == [1, 2], "a transmitted frame does not carry its allocated id")
    print(compact({"selftest": "client_request_ids_thread_safe", "verdict": "pass"}))


def killed_session_fixture_selftest():
    user = "W4O_W4ABCDEF1234"

    class OracleError(Exception):
        def __init__(self, code):
            self.code = code
            super().__init__(self)

    class ProofConnection:
        def __init__(self, rows):
            self.rows = rows
            self.queries = []

        def cursor(self):
            return self

        def execute(self, sql, binds=()):
            require(sql.startswith("SELECT "), "verification connection executed a kill")
            self.queries.append((sql, binds))
            if "SERIAL# FROM" in sql:
                self.result = [(17, 42)]
            elif "USERNAME, STATUS" in sql:
                require(binds == (17, 42), "kill confirmation lost the exact session identity")
                self.result = self.rows
            else:
                self.result = [(1,)]
            return self

        def fetchall(self):
            return self.result

    class Killer:
        def __init__(self, code):
            self.code = code
            self.closed = False
            self.sql = None

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            self.closed = True

        def cursor(self):
            return self

        def execute(self, sql):
            self.sql = sql
            if self.code:
                raise OracleError(self.code)

    for code in (None, 31):
        for rows, state in (([], "gone"), ([(user, "KILLED")], "killed")):
            killer = Killer(code)
            proof = ProofConnection(rows)
            evidence = kill_served_sessions(proof, user, lambda: killer)
            require(killer.closed and killer.sql == kill_session_sql(17, 42)
                    and evidence == [{"sid": 17, "serial": 42,
                                      "kill_error_code": code, "confirmed": state}]
                    and proof.queries[-1][0] == "SELECT 1 FROM DUAL",
                    "kill fixture lost independent confirmation or verification health")
    for rows in ([ ("SYSTEM", "KILLED") ], [(user, "ACTIVE")]):
        try:
            confirm_killed_session(ProofConnection(rows), user, 17, 42, timeout=0)
        except DriverError:
            pass
        else:
            raise DriverError("unproven or foreign killed session was accepted")
    killer = Killer(3113)
    try:
        kill_served_sessions(ProofConnection([]), user, lambda: killer)
    except OracleError as exc:
        require(exc.code == 3113 and killer.closed, "unexpected kill error or cleanup was lost")
    else:
        raise DriverError("unexpected kill error was suppressed")
    try:
        kill_served_sessions(ProofConnection([]), "SYSTEM", lambda: Killer(None))
    except DriverError:
        pass
    else:
        raise DriverError("kill fixture admitted a foreign owner")
    print(compact({"selftest": "kill_connection_isolated_exact_target_independently_confirmed",
                   "verdict": "pass"}))


def metadata_pool_reachability_probe(args):
    """Measure dictionary name resolution in an isolated, registered lab owner."""
    import oracledb
    require(args.lane == "free23" and args.binary, "reachability probe needs FREE23 and a binary")
    settings = load_lane(HERE / "rig.toml", args.lane)
    run_id = new_run_id()
    work = ROOT / "target/e2e/w4/free23" / ("metadata-probe-" + run_id)
    work.mkdir(parents=True, exist_ok=False)
    env = {name: value for name, value in os.environ.items() if not name.startswith("ORACLEMCP_")}
    env.update({"ORACLEMCP_CONFIG": str(work / "profiles.toml"),
                "ORACLEMCP_AUDIT_KEY": secrets.token_hex(32),
                "W4_DB_PASSWORD": admin_password(args.lane, settings),
                "W4_OAUTH_SECRET": secrets.token_hex(32),
                "XDG_STATE_HOME": str(work / "state")})
    client = owner_db = None
    try:
        with (work / "fixture.log").open("x") as log, contextlib.redirect_stdout(log):
            fixture_setup(args.lane, settings, run_id,
                          owner_password_sink=lambda value: env.__setitem__("W4_OWNER_PASSWORD", value))
        owner = "W4O_" + run_id
        owner_db = oracledb.connect(user=owner, password=env["W4_OWNER_PASSWORD"], dsn=settings["dsn"])
        cursor = owner_db.cursor()
        cursor.execute("CREATE FUNCTION MRO_USER_CODE RETURN NUMBER IS BEGIN RETURN 731; END;")
        cursor.execute(f"""CREATE VIEW ALL_TAB_COLS AS SELECT '{owner}' AS owner,
            'T_PARENT_{run_id}' AS table_name, 'ID' AS column_name, 1 AS column_id,
            'NUMBER' AS data_type, MRO_USER_CODE() AS data_length, 'Y' AS nullable,
            CAST(NULL AS VARCHAR2(40)) AS data_default_vc,
            'NO' AS virtual_column, 'NO' AS hidden_column, 'YES' AS user_generated FROM SYS.DUAL""")
        write_lab_config(work / "profiles.toml", args.lane, settings["dsn"], pick_port(),
                         owner=owner, metadata_pool=True)
        client = StdioClient(args.binary, "free23_owner_rw", env)
        initialize(client)
        info = tool_payload(client.rpc("tools/call", {"name": "oracle_connection_info", "arguments": {}}))
        reply = tool_payload(client.rpc("tools/call", {"name": "oracle_describe",
                             "arguments": {"owner": owner, "table_name": "T_PARENT_" + run_id}}))
        require(reply.get("isError") is not True, "dictionary probe refused: " + compact(scrub(reply)))
        require(info.get("structuredContent", {}).get("stateless_read_connection", {}).get("strategy")
                == "stateless_metadata_pool", "probe must use the metadata pool")
        columns = reply.get("structuredContent", {}).get("columns", [])
        reached = any(column.get("DATA_LENGTH") == "731" for column in columns)
        result = {"lane": args.lane, "binary_source_sha": args.binary_source_sha,
                  "binary_sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                  "tool": "oracle_describe", "catalog_query_id": "DescribeColumns",
                  "probe": "run-owned ALL_TAB_COLS view calls MRO_USER_CODE returning731",
                  "application_user_code_reached": reached,
                  "connection_info": scrub(info), "response": scrub(reply),
                  "no_claim": "READ ONLY does not prevent autonomous transactions or user-code execution"}
        (work / "reachability.json").write_text(json.dumps(result, indent=2) + "\n")
        print(compact({"probe": "metadata_pool_reachability", "application_user_code_reached": reached,
                       "evidence": str(work / "reachability.json")}))
    finally:
        if client is not None:
            client.close()
        if owner_db is not None:
            owner_db.close()
        with (work / "teardown.log").open("x") as log, contextlib.redirect_stdout(log):
            fixture_teardown(args.lane, settings, run_id)


def dependency_deadline_config_selftest():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "profiles.toml"
        args = (path, "free23", "localhost:1523/FREEPDB1", 7070)
        write_lab_config(*args)
        ordinary = tomllib.loads(path.read_text())
        write_lab_config(*args, impact_dependency_timeout_ms=1)
        bounded = tomllib.loads(path.read_text())
        default = next(p for p in bounded["profiles"] if p["name"] == bounded["default_profile"])
        require(default.pop("impact_dependency_timeout_ms", None) == 1,
                "the selected DDL lane needs the one-millisecond dependency deadline")
        require(ordinary == bounded and all(p["name"] != "free23_impact_timeout" for p in ordinary["profiles"]),
                "only the dependency deadline may change between ordinary and bounded configurations")


def metadata_pool_config_selftest():
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "profiles.toml"
        for mode in (None, False, True):
            write_lab_config(path, "free23", "localhost:1523/FREEPDB1", 7070,
                             metadata_pool=True, metadata_read_only_transaction=mode)
            profiles = tomllib.loads(path.read_text())["profiles"]
            require(profiles and all(profile["pool"]["max_size"] == 2
                                    and profile["pool"]["min_idle"] == 0 for profile in profiles),
                    "baseline/off/on must use the same metadata pool")
            for profile in profiles:
                if mode is None:
                    require("metadata_read_only_transaction" not in profile,
                            "baseline binary must not receive the new option")
                else:
                    require(profile["metadata_read_only_transaction"] is mode,
                            "profile option must be an actual TOML boolean")
        write_lab_config(path, "free23", "localhost:1523/FREEPDB1", 7070)
        require(all("pool" not in profile and "metadata_read_only_transaction" not in profile
                    for profile in tomllib.loads(path.read_text())["profiles"]),
                "ordinary W4 configuration must remain unchanged")
        write_lab_config(path, "free23", "localhost:1523/FREEPDB1", 7070,
                         metadata_read_only_transaction=False)
        require(all("pool" not in profile and profile["metadata_read_only_transaction"] is False
                    for profile in tomllib.loads(path.read_text())["profiles"]),
                "explicit off must also exercise the existing default configuration")
    print(compact({"selftest": "metadata_pool_baseline_off_on_config", "verdict": "pass"}))


def golden_path_selftest():
    # Preserve fixtures under target; each run is isolated, including its symlinks.
    directory = ROOT / "target/e2e/w4/selftest" / ("golden-path-" + secrets.token_hex(8))
    root = directory / "goldens"
    nested = root / "ops-tools"
    nested.mkdir(parents=True)
    expected = {"status": "proved"}
    for path in (root / "legacy.json", nested / "profile.json", directory / "outside.json"):
        path.write_text(json.dumps(expected))
    (root / "escape.json").symlink_to(directory / "outside.json")
    (root / "outside").symlink_to(directory, target_is_directory=True)
    reply = {"result": {"structuredContent": expected}}
    for name in ("legacy.json", "ops-tools/profile.json"):
        verify_expect({"golden": name}, reply, root)
    verify_expect({"goldens": ["legacy.json", "ops-tools/profile.json"]}, reply, root)
    for name in ("../outside.json", "ops-tools/../legacy.json", "./legacy.json",
                 "/absolute.json", "ops-tools//profile.json", "ops-tools/profile.txt",
                 "ops-tools\\profile.json", "escape.json", "outside/outside.json",
                 "missing.json", "ops-tools", "", None):
        for selector in ("golden", "goldens"):
            expectation = {selector: name if selector == "golden" else ["legacy.json", name]}
            try:
                verify_expect(expectation, reply, root)
            except DriverError:
                pass
            else:
                raise DriverError(f"golden path selftest accepted {name!r} via {selector}")
    verify_expect_shape({"golden": "ops-tools/ops-tools-list-profiles.${lane}.json"})
    # A pointer freezes only its sub-document; the rest of the reply is free.
    pointed = {"result": {"structuredContent": {"confirm": secrets.token_hex(8), "impact": expected}}}
    verify_expect({"golden": "legacy.json", "golden_pointer": "/impact"}, pointed, root)
    verify_expect_shape({"golden": "impact/effects.json", "golden_pointer": "/impact/effects"})
    for expectation, why in (
            ({"golden": "legacy.json", "golden_pointer": "/confirm"}, "pointed sub-document differs"),
            ({"golden": "legacy.json", "golden_pointer": "/absent"}, "missing pointer"),
            ({"golden": "legacy.json"}, "whole reply differs")):
        try:
            verify_expect(expectation, pointed, root)
        except DriverError:
            pass
        else:
            raise DriverError(f"golden pointer selftest accepted {why}")
    for shape in ({"golden": "impact/effects.json", "golden_pointer": "impact"},
                  {"golden": "impact/effects.json", "golden_pointer": "/"},
                  {"json_subset": {"a": 1}, "golden_pointer": "/a"}):
        try:
            verify_expect_shape(shape)
        except DriverError:
            pass
        else:
            raise DriverError(f"golden pointer selftest accepted shape {shape}")
    print(compact({"selftest": "golden_relative_paths_and_escape_refusals", "verdict": "pass"}))


def argument_deprecations_selftest():
    # Checker unit cases only; the live alias matrix uses the release binary.
    note = argument_deprecation("table")
    expected = {"json_subset": {"rows": [{"ID": "1"}]}, "deprecations": [note]}
    verify_expect_shape(expected)
    reply = {"result": {"isError": False, "structuredContent": {"rows": [{"ID": "1"}]},
                        "_meta": {"deprecations": [note]}}}
    verify_expect(expected, reply)
    for notes in ([], [note, note], [{**note, "canonical": "table"}],
                  [{**note, "removal": "0.15.0"}], [{**note, "note": "wrong"}]):
        bad = {"result": {**reply["result"], "_meta": {"deprecations": notes}}}
        try:
            verify_expect(expected, bad)
        except DriverError:
            continue
        raise DriverError("deprecation checker accepted missing, extra, or incorrect metadata")
    verify_expect({"json_subset": {"rows": [{"ID": "1"}]}, "deprecations": []},
                  {"result": {"isError": False, "structuredContent": {"rows": [{"ID": "1"}]}}})
    print(compact({"selftest": "exact_argument_deprecation_metadata", "verdict": "pass"}))


def timeout_budget_selftest():
    # Checker unit cases; actual profile/Oracle timing is verified by the live case.
    case = next(case for case in load_cases() if case.get("runtime_timeout_probe"))
    sql = case["call"]["arguments"]["sql"].replace("${owner}", "W4O_W40000ABCDEF")
    require(long_read_owner(sql) == "W4O_W40000ABCDEF", "long-read owner fixture expansion differs")
    stderr = "profiles.w4_zero.call_timeout_seconds: minimum 1"
    verify_zero_timeout_startup(2, "", stderr)
    for exit_code, stdout, error in ((0, "", stderr), (2, "", "other error"),
                                    (2, '{"jsonrpc":"2.0"}', stderr)):
        try:
            verify_zero_timeout_startup(exit_code, stdout, error)
        except DriverError:
            continue
        raise DriverError("zero-timeout checker accepted startup without exact refusal")
    timeout = {"result": {"isError": True, "structuredContent": {"error_class": "TIMEOUT"}}}
    verify_timeout_budget(timeout, 2, True)
    for reply, elapsed, observed in ((timeout, 0.1, True), (timeout, 11, True),
                                     (timeout, 2, False),
                                     ({"result": {"isError": True, "structuredContent": {
                                         "error_class": "FORBIDDEN_STATEMENT"}}}, 2, True)):
        try:
            verify_timeout_budget(reply, elapsed, observed)
        except DriverError:
            continue
        raise DriverError("timeout checker accepted a fast refusal, late response or unobserved query")
    print(compact({"selftest": "exact_zero_refusal_and_observed_bounded_timeout", "verdict": "pass"}))


def alias_and_refusal_verifiers_selftest():
    # Checker units only. Native Oracle and wire evidence is produced separately.
    payload = {"error_class": "INVALID_ARGUMENTS", "next_steps": ["inspect the documented schema"]}
    envelope = {"jsonrpc": "2.0", "id": 1, "result": {"content": [], "isError": True, "structuredContent": payload}}
    verify_envelope(envelope)
    for bad in (None, [], "retry", [""], ["   "], ["retry", None]):
        structured = {**payload, "next_steps": bad}
        try:
            verify_envelope({**envelope, "result": {**envelope["result"], "structuredContent": structured}})
        except DriverError:
            continue
        raise DriverError("common refusal verifier accepted missing, empty or malformed next_steps")
    missing = {key: value for key, value in payload.items() if key != "next_steps"}
    try:
        verify_envelope({"jsonrpc": "2.0", "id": 1, "error": {"code": -32602, "message": "invalid arguments", "data": missing}})
    except DriverError:
        pass
    else:
        raise DriverError("typed JSON-RPC refusal accepted missing next_steps")
    left = {"case": {"actual": {"rows": [{"ID": "1"}]}, "db_reread_actual": [[[1]]]}, "audit_semantics": [{"tool": "oracle_execute", "outcome": "SUCCEEDED"}]}
    aliases.verify_equivalent_runs(sys.modules[__name__], left, left, {})
    for wrong in ({**left, "case": {**left["case"], "actual": {"rows": [{"ID": "2"}]}}},
                  {**left, "case": {**left["case"], "db_reread_actual": [[[2]]]}},
                  {**left, "audit_semantics": [{"tool": "oracle_execute", "outcome": "FAILED"}]}):
        try:
            aliases.verify_equivalent_runs(sys.modules[__name__], left, wrong, {})
        except DriverError:
            continue
        raise DriverError("alias comparator accepted changed rows, independent state or audit outcome")
    for column in ("scn", "timestamp", "token", "tool", "custom_catalog_generation",
                   "compile_parse_closure_digest", "dependency_hash", "last_ddl_time"):
        before = {**left, "case": {"actual": {"rows": [{column: "first-value"}]}}}
        after = {**left, "case": {"actual": {"rows": [{column: "changed-value"}]}}}
        try:
            aliases.verify_equivalent_runs(sys.modules[__name__], before, after, {})
        except DriverError:
            continue
        raise DriverError(f"alias comparator scrubbed semantic row column {column}")
    aliases.freshness_equivalence_selftest(sys.modules[__name__])
    aliases.binding_freshness_selftest(sys.modules[__name__])
    certificate = {"audit_entry_hash": "sha256:" + "a" * 64, "profile": "free23", "decisions": []}
    masking = {key: value for key, value in certificate.items() if key != "audit_entry_hash"}
    masked = {"case": {"actual": {"structuredContent": {"mask_certificate": certificate}}},
              "audit": [{"entry_hash": certificate["audit_entry_hash"], "outcome": "SUCCEEDED",
                         "result_masking": masking}], "audit_semantics": []}
    aliases.verify_equivalent_runs(sys.modules[__name__], masked, masked, {})
    try:
        aliases.verify_equivalent_runs(sys.modules[__name__], masked, {**masked, "audit": []}, {})
    except DriverError:
        pass
    else:
        raise DriverError("alias comparison accepted an unbound mask certificate")
    generation = {"case": {"actual": {"structuredContent": {"custom_catalog_generation": 3}}},
                  "audit_semantics": []}
    advanced = {**generation, "case": {"actual": {"structuredContent": {"custom_catalog_generation": 5}}}}
    aliases.verify_equivalent_runs(sys.modules[__name__], generation, advanced, {})
    try:
        aliases.verify_equivalent_runs(sys.modules[__name__], generation, generation, {})
    except DriverError:
        pass
    else:
        raise DriverError("alias comparison accepted a nonadvancing profile catalogue")
    for verified in (False, True):
        rows = [{"lane": "free23", "transport": "stdio", "verdict": "fail", "audit_pending_final_chain": True},
                {"lane": "free23", "transport": "stdio", "verdict": "fail", "failure": {"detail": "semantic failure"}},
                {"lane": "free23", "transport": "stdio", "verdict": "fail", "audit_pending_final_chain": True,
                 "verification_failure": {"detail": "late cleanup failed"}}]
        aliases.finalize_audit_rows(rows, "free23", "stdio", verified)
        require(rows[0]["verdict"] == ("pass" if verified else "fail")
                and rows[1]["verdict"] == "fail" and rows[2]["verdict"] == "fail",
                "audit finalization accepted an invalid chain or overrode semantic failure")
    print(compact({"selftest": "alias_state_audit_and_all_typed_refusal_next_steps", "verdict": "pass"}))


def current_row_lock_wait_selftest():
    import sqlite3
    with contextlib.closing(sqlite3.connect(":memory:")) as observer:
        observer.execute("CREATE TABLE V$SQL (SQL_ID, CHILD_NUMBER, SQL_TEXT)")
        observer.execute("CREATE TABLE V$SESSION (SQL_ID, SQL_CHILD_NUMBER, STATUS, STATE, EVENT)")
        observer.execute("INSERT INTO V$SQL VALUES ('holder', 0, 'UPDATE /* W4MARK_TX */ t SET n = 1')")
        observer.execute("INSERT INTO V$SESSION VALUES ('holder', 0, 'ACTIVE', NULL, "
                         "'enq: TX - row lock contention')")
        for state, expected in [("WAITING", 1), ("WAITED KNOWN TIME", 0), ("WAITED SHORT TIME", 0)]:
            observer.execute("UPDATE V$SESSION SET STATE = ?", (state,))
            count = active_cancel_marker_count(observer, "W4MARK_TX", blocked_on_row=True)
            require(count == expected, f"row-lock barrier counted {count} sessions in state {state}")
            require(active_cancel_marker_count(observer, "W4MARK_TX") == 1,
                    "the marked SQL should still be active after its row wait ends")


def late_lifecycle_selftest():
    """pe8dy: a retired stdio session's lane_lifecycle record must not enter the next slice."""
    lifecycle = {"tool": "lane_lifecycle", "decision": "ALLOWED", "outcome": "ROLLED_BACK",
                 "cancel": {"kind": "Shutdown", "reason": "server_shutdown"},
                 "subject": {"stable_id": "uid:1:session:previous"}}
    level = {"tool": "oracle_set_session_level", "decision": "STEP_UP_REQUIRED", "outcome": "SUCCEEDED",
             "subject": {"stable_id": "uid:1:session:current"}}

    class Stdin:
        def __init__(self, process):
            self.process = process

        def close(self):
            self.process.exited = True
            self.process.broker.start()

    class Process:
        """The proxy exits at once; the broker audits the lane close afterwards."""

        def __init__(self, audit, released):
            self.exited = False
            self.stdin = Stdin(self)

            def broker():
                released.wait(timeout=0.2)
                with audit.open("a") as ledger:
                    ledger.write(compact(lifecycle) + "\n")
            self.broker = threading.Thread(target=broker, daemon=True)

        def poll(self):
            return 0 if self.exited else None

        def wait(self, timeout=None):
            return 0

    def client(audit, released):
        fake = StdioClient.__new__(StdioClient)
        fake.process = Process(audit, released)
        fake.audit_path = audit
        fake.closed_at_audit = None
        fake.stderr_tail = collections.deque(maxlen=20)
        return fake

    def next_case(audit, released):
        before = len(audit_records(audit))
        released.set()
        return before

    with tempfile.TemporaryDirectory() as raw:
        # Reproduction: a bare close lets the record land after the next offset.
        audit = Path(raw) / "race.jsonl"
        audit.write_text("")
        released = threading.Event()
        racing = client(audit, released)
        racing.close()
        before = next_case(audit, released)
        racing.process.broker.join(timeout=5)
        with audit.open("a") as ledger:
            ledger.write(compact(level) + "\n")
        try:
            verify_audit_records([level], audit_records(audit)[before:])
        except DriverError as exc:
            require("audit record count differs: expected 1, observed 2" in str(exc),
                    "late lifecycle reproduction failed for the wrong reason")
        else:
            raise DriverError("late lifecycle reproduction did not reach the next slice")

        # Fix: retiring the client waits for its own lifecycle record.
        audit = Path(raw) / "fixed.jsonl"
        audit.write_text("")
        released = threading.Event()
        retired = client(audit, released)
        retire_client(retired)
        before = next_case(audit, released)
        retired.process.broker.join(timeout=5)
        with audit.open("a") as ledger:
            ledger.write(compact(level) + "\n")
        verify_audit_records([level], audit_records(audit)[before:])
        require(audit_records(audit)[:before] == [lifecycle],
                "retired session's lifecycle record must precede the next offset")

        # The barrier fails loudly instead of proceeding when no record arrives.
        silent = client(Path(raw) / "silent.jsonl", threading.Event())
        silent.process.broker = threading.Thread(target=lambda: None)
        silent.close()
        try:
            silent.await_lifecycle(timeout=0.2)
        except DriverError as exc:
            require("wrote no lane_lifecycle record" in str(exc), "wrong missing-lifecycle failure")
        else:
            raise DriverError("missing lifecycle record was not reported")

        # A client that was never closed while alive (killed) has nothing to await.
        killed = client(Path(raw) / "killed.jsonl", threading.Event())
        killed.process.exited = True
        killed.close()
        require(killed.await_lifecycle(timeout=0.2) is None, "killed client must not wait")


def selftest():
    impact.selftest()
    late_lifecycle_selftest()
    custom_tools.differential_selftest(sys.modules[__name__])
    current_row_lock_wait_selftest()
    preview_rate_selftest()
    ci_verdict_selftest()
    alias_and_refusal_verifiers_selftest()
    timeout_budget_selftest()
    argument_deprecations_selftest()
    json_subset_refusal_selftest()
    metadata_pool_config_selftest()
    dependency_deadline_config_selftest()
    golden_path_selftest()
    audit_report_timeline_selftest()
    release_schedule_selftest()
    retention_probe_selftest()
    cross_dictionary_grant_selftest()
    flashback_grant_selftest()
    awr_environment_selftest()
    awr_attestation_config_selftest()
    awr_unattested_probe_selftest()
    failed_results_selftest()
    killed_dml_audit_selftest()
    impact_probe_audit_selftest()
    level_expiry_audit_selftest()
    independent_step_reread_selftest()
    killed_session_fixture_selftest()
    grant_step_selftest()
    grant_relations.selftest(sys.modules[__name__])
    fixture_ddl_selftest()
    client_request_id_selftest()
    load_cases()
    expected_live_ids = {
        "w4_get_source_argument_class": "rel012_i38_argument_class",
        "w4_sample_rows_generated_refusal": "rel012_i42_generated_refusal",
        "w4_query_audit_failure_cause": "rel012_i45_audit_failure_cause",
    }
    mapped_results = {"cases": [
        {"case_id": test_id, "test_id": test_id, "lane": "free23",
         "transport": "stdio", "verdict": "pass"}
        for test_id in expected_live_ids
    ]}
    mapped = map_live_manifest_case_ids(mapped_results, json.loads(RELEASE_MANIFEST.read_text()),
                                        set(expected_live_ids.values()))
    require(mapped and {row["case_id"] for row in mapped_results["cases"]}
            == set(expected_live_ids.values()),
            "live manifest test_ids were not normalized to their release case_ids")
    version_case = {
        "requires": [],
        "expect": {"json_subset": {"columns": [
            {"COLUMN_NAME": "LABEL", "DATA_DEFAULT": "'w4' "}]}},
        "expect_by_version": {
            "23": {"json_subset": {"columns": [
                {"COLUMN_NAME": "LABEL", "DATA_DEFAULT": "'w4' "}]}},
            "pre23": {"json_subset": {"columns": [
                {"COLUMN_NAME": "LABEL", "DATA_DEFAULT": None}]}}},
        "on_unsupported": {"error_class": "INVALID_ARGUMENTS"},
    }
    require(expected_for_case(version_case, {"version:23"})["json_subset"]["columns"][0]
            ["DATA_DEFAULT"] == "'w4' ", "23ai expectation did not retain bounded default text")
    require(expected_for_case(version_case, {"version:18"})["json_subset"]["columns"][0]
            ["DATA_DEFAULT"] is None, "pre-23 expectation did not require a null default")
    original_marker = "W4MARK_FGAHANDLER000001"
    marker_case = {"call": {"arguments": {"sql": f"SELECT 1 /* {original_marker} */"},
                            "vsql_absent_marker": original_marker}}
    first = freshen_vsql_marker(marker_case)
    second = freshen_vsql_marker(marker_case)
    for expanded in (first, second):
        marker = expanded["call"]["vsql_absent_marker"]
        require(re.fullmatch(r"W4MARK_[A-Z0-9]{12,32}", marker) is not None,
                "fresh V$SQL marker has invalid shape")
        require(marker in expanded["call"]["arguments"]["sql"]
                and original_marker not in expanded["call"]["arguments"]["sql"],
                "fresh V$SQL marker did not replace the sent SQL")
    require(first["call"]["vsql_absent_marker"] != second["call"]["vsql_absent_marker"],
            "two runs reused a V$SQL refusal marker")
    require(marker_case["call"]["vsql_absent_marker"] == original_marker,
            "fresh V$SQL marker mutated the manifest case")
    hard_parse_record = {
        "tool": "hard_parse_evidence_unavailable[served_tool=oracle_query;observation=hard_parse_evidence_no_privilege]",
        "danger_level": "READ_ONLY", "decision": "ALLOWED", "outcome": "SUCCEEDED",
    }
    require(audit_record_matches([hard_parse_record], hard_parse_record),
            "exact audit fields did not match the readable record")
    changed_observation = {**hard_parse_record,
                           "tool": hard_parse_record["tool"].replace(
                               "hard_parse_evidence_no_privilege", "different_observation")}
    require(not audit_record_matches([hard_parse_record], changed_observation),
            "audit matcher accepted a different observation code")
    scoped_records = audit_records_since([hard_parse_record, {"tool": "oracle_query"}], 1)
    require(not audit_record_matches(scoped_records, hard_parse_record),
            "an earlier audit record satisfied a later step's assertion")
    print(compact({"selftest": "audit_record_exact_observation", "verdict": "pass"}))
    synthetic_descriptor = {"inputSchema": {"type": "object", "properties": {
        "object_name": {"type": "string"}}, "required": ["object_name"]}}
    generated = list(generic_contract_cases(
        {"oracle_synthetic": synthetic_descriptor}, "free23",
        {"oracle_synthetic": {"object_name": "W4O_VALID"}}))
    require(generated[0]["call"]["baseline_arguments"] == {"object_name": "W4O_VALID"},
            "per-family contract baseline did not override schema placeholder")
    enum_schema = {"inputSchema": {"type": "object", "properties": {
        "level": {"type": "string", "enum": ["READ_ONLY", "DDL"]},
        "target_level": {"type": "string", "enum": ["READ_ONLY", "DDL"],
                         "description": "Alias for level."}},
        "required": ["level"]}}
    enum_cases = list(generic_contract_cases(
        {"oracle_synthetic_level": enum_schema}, "free23"))
    alias_enum = next(case for case in enum_cases
                      if case["case_id"].endswith("target_level_wrong_enum"))
    require(alias_enum["call"]["baseline_arguments"] == {"target_level": "READ_ONLY"}
            and alias_enum["call"]["arguments"] ==
            {"target_level": "__w4_wrong_enum__"},
            "enum alias cases must never send canonical and alias fields together")
    selected_enum = select_requested_cases(
        [{"case_id": "w4_file_case"}], enum_cases,
        [alias_enum["case_id"]])
    require(selected_enum == [alias_enum],
            "--case must select a generated enum contract case after descriptor discovery")
    # A requested stdio-only file case is absent from HTTP's local family, but
    # remains selected for the whole run after its stdio pass succeeds.
    stdio_only = {"case_id": "w4_stdio_only", "transports": ["stdio"]}
    selected_case_ids = set()
    for file_cases in ([stdio_only], []):
        requested_here = {"w4_stdio_only"} & {case["case_id"] for case in file_cases}
        selected_case_ids.update(requested_here)
        select_requested_cases(file_cases, [], requested_here)
    require(selected_case_ids == {"w4_stdio_only"},
            "--case selection lost a stdio-only case during the HTTP pass")
    sql_id = schema_placeholder(
        {"type": "string", "minLength": 13, "maxLength": 13}, "sql_id")
    require(isinstance(sql_id, str) and len(sql_id) == 13,
            "SQL-ID placeholder must satisfy the advertised 13-character bound")
    ddl = schema_placeholder({"type": "string"}, "ddl")
    require(ddl.startswith("CREATE TABLE ") and ddl.endswith("(ID NUMBER)"),
            "DDL placeholder must be a real CREATE TABLE statement")
    ddl_alias = schema_placeholder(
        {"type": "string", "description": "Alias for ddl."}, "sql")
    require(ddl_alias == ddl, "DDL aliases must receive a real CREATE TABLE statement")
    source_code = schema_placeholder({"type": "string"}, "source_code")
    require(source_code.startswith("CREATE OR REPLACE VIEW ")
            and " AS SELECT 1 AS ID FROM dual" in source_code,
            "source-code placeholder must be a real CREATE OR REPLACE statement")
    source_alias = schema_placeholder(
        {"type": "string", "description": "Runtime compatibility alias for source_code."},
        "sql")
    require(source_alias == source_code,
            "source-code aliases must receive a real CREATE OR REPLACE statement")
    rejected_marker = {"case_id": "w4_selftest_marker", "tool": "oracle_synthetic",
                       "level": "READ_ONLY", "transports": ["stdio"],
                       "requires": ["priv:SELECT_V_SQL"], "setup": [],
                       "call": {"arguments": {}, "vsql_absent_marker": "not_synthetic"},
                       "expect": {"error_class": "INVALID_ARGUMENTS"},
                       "db_reread": [], "audit_expect": [],
                       "on_unsupported": {"error_class": "INVALID_ARGUMENTS"}}
    require(expand_case("${owner}.T_TYPES_${run_id}", "W41234ABCDEF", "stdio") ==
            "W4O_W41234ABCDEF.T_TYPES_W41234ABCDEF", "run-owned placeholder expansion failed")
    require(scrub({"meta": {"timestamp": "moving"},
                   "rows": [{"timestamp": "2020-02-29 23:30:00 +05:45"}]}) ==
            {"meta": {"timestamp": "<volatile>"},
             "rows": [{"timestamp": "2020-02-29 23:30:00 +05:45"}]},
            "scrubber hid semantic timestamp or leaked metadata timestamp")
    correct = {"jsonrpc": "2.0", "id": 1, "result": {"content": [], "isError": False,
               "structuredContent": {"rows": [[1], [2]]}}}
    verify_expect({"rows": [[1], [2]]}, correct)
    marker_rows = {"result": {"content": [], "isError": False,
                   "structuredContent": {"rows": [{"SQL_TEXT": "SELECT /* W4MARK */ 1 FROM DUAL"}]}}}
    verify_row_contains(marker_rows, {"SQL_TEXT": "W4MARK"})
    finding_rows = {"result": {"content": [], "isError": False,
                    "structuredContent": {"findings": [
                        {"detail": {"rows": [{"OWNER": "W4O", "OBJECT_TYPE": "PROCEDURE",
                                                "SAMPLE_OBJECTS": "P_BAD_W4MARK"}]}}]}}}
    verify_finding_row_contains(finding_rows,
                                {"OWNER": "W4O", "OBJECT_TYPE": "PROCEDURE",
                                 "SAMPLE_OBJECTS": "P_BAD_W4MARK"})
    def rejected(label, operation):
        try:
            operation()
        except DriverError:
            print(compact({"selftest": label, "verdict": "rejected"}))
        else:
            raise DriverError(f"selftest accepted planted {label}")
    rejected("invalid_vsql_marker", lambda: validate_case(rejected_marker, "selftest"))
    rejected("foreign_killed_session_target", lambda: validate_case(
        {**rejected_marker,
         "tool": "oracle_query",
         "transports": ["stdio"],
         "call": {"arguments": {"sql": "SELECT 1 FROM dual"},
                  "kill_served_session_user": "SYSTEM"}}, "selftest"))
    rejected("edition_tool_advertised_on_opt_out_profile", lambda: edition_registry_tools(
        None, "stdio", {}, "free23", "", None, {"oracle_change_request": {}}))

    rejected("foreign_killed_session_dml_target", lambda: validate_case(
        {**rejected_marker,
         "tool": "oracle_execute",
         "level": "READ_WRITE",
         "transports": ["stdio"],
         "call": {"arguments": {"sql": "UPDATE T SET X = 1"}, "mutation": True,
                  "kill_served_session_dml_user": "SYSTEM"}}, "selftest"))
    rejected("wrong_row_order", lambda: verify_expect({"rows": [[2], [1]]}, correct))
    exact_keys = {"json_subset": {"rows": [[1], [2]]}, "json_keys": ["rows"]}
    verify_expect_shape(exact_keys)
    verify_expect(exact_keys, correct)
    extra_section = json.loads(json.dumps(correct))
    extra_section["result"]["structuredContent"]["recent_ddl"] = []
    rejected("orient_include_ignored_extra_section", lambda: verify_expect(exact_keys, extra_section))
    rejected("duplicate_exact_json_keys", lambda: verify_expect_shape(
        {**exact_keys, "json_keys": ["rows", "rows"]}))
    rejected("incomplete_exact_json_keys", lambda: verify_expect_shape(
        {**exact_keys, "json_keys": ["recent_ddl"]}))
    rejected("awr_without_independent_database_read", lambda: verify_expect(
        {**exact_keys, "awr_timeline_exact": True}, correct))
    rejected("row_contains_marker_absent",
             lambda: verify_row_contains(marker_rows, {"SQL_TEXT": "OTHER_MARKER"}))
    rejected("finding_row_contains_marker_absent",
             lambda: verify_finding_row_contains(
                 finding_rows, {"SAMPLE_OBJECTS": "P_BAD_OTHER_MARKER"}))
    rejected("malformed_wire_envelope", lambda: verify_envelope({"result": {"content": []}}))
    rejected("missing_output_schema_key", lambda: verify_envelope(
        correct, {"outputSchema": {"type": "object", "required": ["missing"]}}))
    rejected("unresolved_placeholder", lambda: expand_case("${unknown}", "W41234ABCDEF", "stdio"))
    rejected("non_owned_setup", lambda: apply_setup(object(), [{"sql": "DROP TABLE OTHER_TABLE"}]))
    error = {"jsonrpc": "2.0", "id": 1, "result": {"content": [], "isError": True,
             "structuredContent": {"error_class": "INVALID_ARGUMENTS", "next_steps": ["correct the request arguments"]}}}
    rejected("wrong_error_class", lambda: verify_expect({"error_class": "FORBIDDEN_STATEMENT"}, error))
    plan_reply = {"result": {"content": [], "isError": False, "structuredContent": {
        "diagnostic_write": {"statement_id": "OMCP_" + "A" * 24,
                             "savepoint": "OMCP_EXPLAIN_PLAN", "rolled_back": True}}}}
    require(explain_statement_id(plan_reply) == "OMCP_" + "A" * 24,
            "EXPLAIN statement-id verifier lost the generated identifier")
    rejected("invalid_explain_statement_id", lambda: explain_statement_id({
        "result": {"content": [], "isError": False, "structuredContent": {
            "diagnostic_write": {"statement_id": "unsafe", "savepoint": "OMCP_EXPLAIN_PLAN",
                                 "rolled_back": True}}}}))
    rejected("untyped_error_class_family", lambda: verify_expect(
        {"error_classes": ["FORBIDDEN_STATEMENT"]}, error))
    rejected("missing_audit_record", lambda: verify_audit([{"tool": "oracle_query"}], [], True))
    rejected("extra_audit_record", lambda: verify_audit(
        [{"tool": "oracle_query"}],
        [{"tool": "oracle_query"}, {"tool": "oracle_execute"}], True))
    rejected("wrong_audit_order", lambda: verify_audit(
        [{"tool": "oracle_query"}, {"tool": "oracle_execute"}],
        [{"tool": "oracle_execute"}, {"tool": "oracle_query"}], True))
    rejected("broken_chain", lambda: verify_audit([], [], False))
    class StubClient:
        def __init__(self):
            self.calls = 0

        def rpc(self, method, params, raw_arguments=None):
            self.calls += 1
            return error

    unsupported = {"case_id": "w4_selftest_unsupported", "tool": "oracle_query",
                   "level": "READ_ONLY", "requires": ["feature:VECTOR"], "setup": [],
                   "call": {"arguments": {}}, "expect": {"rows": [[1]]},
                   "on_unsupported": {"error_class": "INVALID_ARGUMENTS"},
                   "db_reread": [], "audit_expect": []}
    mutation_step_audit = {"case_id": "w4_selftest_mutation_step_audit", "tool": "oracle_diff",
                           "level": "READ_WRITE", "transports": ["stdio"], "requires": [], "setup": [],
                           "steps": [{"audit_record": {"tool": "oracle_execute",
                                                        "decision": "ALLOWED",
                                                        "outcome": "SUCCEEDED"}}],
                           "call": {"arguments": {}, "mutation": True},
                           "expect": {"error_class": "INVALID_ARGUMENTS"},
                           "on_unsupported": {"error_class": "INVALID_ARGUMENTS"},
                           "db_reread": [{"sql": "SELECT 1 FROM dual", "rows": [[1]]}],
                           "audit_expect": []}
    validate_case(mutation_step_audit, "selftest")
    print(compact({"selftest": "mutation_step_audit_is_accepted", "verdict": "pass"}))
    rejected("mutation_without_any_audit", lambda: validate_case(
        {**mutation_step_audit, "steps": []}, "selftest"))
    stub = StubClient()
    unsupported_row = run_case(stub, unsupported, "stdio", "xe18", set(), object(),
                               BarrierPool(), Path("unused"), Path("unused"), {})
    require(stub.calls == 1 and unsupported_row["verdict"] == "pass",
            "unsupported case silently skipped instead of asserting typed refusal")
    print(compact({"selftest": "unsupported_not_skipped", "verdict": "pass"}))
    class CleanupConnection:
        def __init__(self, restore=True):
            self.label = "w4-commit-race"
            self.commits = 0
            self.restore = restore

        def cursor(self):
            return self

        def execute(self, sql):
            if sql.startswith("UPDATE") and self.restore:
                self.label = "parent-2"
            return self

        def fetchall(self):
            return [(2, self.label)]

        def commit(self):
            self.commits += 1

    cleanup_case = {**unsupported, "requires": [],
                    "cleanup": [{"sql": "UPDATE W4O_W41234ABCDEF.T_PARENT_W41234ABCDEF SET LABEL = 'parent-2' WHERE ID = 2"}],
                    "cleanup_reread": [{"sql": "SELECT ID, LABEL FROM W4O_W41234ABCDEF.T_PARENT_W41234ABCDEF WHERE ID = 2",
                                        "rows": [[2, "parent-2"]]}]}
    for expected, verdict in (({"error_class": "INVALID_ARGUMENTS"}, "pass"),
                              ({"rows": [[1]]}, "fail")):
        cleanup_connection = CleanupConnection()
        cleanup_row = run_case(StubClient(), {**cleanup_case, "expect": expected}, "stdio", "free23",
                               set(), cleanup_connection, BarrierPool(), Path("unused"), Path("unused"), {})
        require(cleanup_row["verdict"] == verdict and cleanup_connection.commits == 1
                and cleanup_row.get("cleanup_reread_actual") == [[[2, "parent-2"]]],
                "case cleanup must restore and independently reread state even after verification fails")
    cleanup_row = run_case(StubClient(), {**cleanup_case, "expect": {"error_class": "INVALID_ARGUMENTS"}},
                           "stdio", "free23", set(), CleanupConnection(restore=False), BarrierPool(),
                           Path("unused"), Path("unused"), {})
    require(cleanup_row["verdict"] == "fail" and "cleanup_failure" in cleanup_row,
            "cleanup reread must fail a case that leaves its committed row behind")
    print(compact({"selftest": "commit_race_cleanup_on_success_and_failure", "verdict": "pass"}))
    retry_case = {**unsupported, "requires": [],
                  "expect": {"error_class": "INVALID_ARGUMENTS"},
                  "call": {"arguments": {}, "retry": True}}
    retry_stub = StubClient()
    retry_row = run_case(retry_stub, retry_case, "stdio", "free23", set(), object(),
                         BarrierPool(), Path("unused"), Path("unused"), {})
    require(retry_stub.calls == 2 and retry_row["verdict"] == "pass",
            "retry path failed to issue two independently verified calls")
    class StepStub:
        """Plays a server for the preview -> confirm -> replay sequence."""

        def __init__(self, replay_accepted=False, status_level="READ_ONLY"):
            self.replay_accepted = replay_accepted
            self.status_level = status_level
            self.executions = 0
            self.sent = []

        def rpc(self, method, params, raw_arguments=None):
            self.sent.append(params)
            args = params["arguments"]
            if params["name"] == "oracle_preview_sql":
                structured = {"execute_confirmation": {"confirm": "tok-synthetic-1"}}
                return {"jsonrpc": "2.0", "id": 1, "result": {
                    "content": [], "isError": False, "structuredContent": structured}}
            if params["name"] == "oracle_set_session_level":
                return {"jsonrpc": "2.0", "id": 1, "result": {
                    "content": [], "isError": False,
                    "structuredContent": {"session": {"current_level": self.status_level}}}}
            self.executions += 1
            accepted = self.executions == 1 or self.replay_accepted
            require(args.get("confirm") == "tok-synthetic-1", "stub received an unfilled capture")
            structured = ({"executed": True, "committed": True} if accepted
                          else {"error_class": "CHALLENGE_REQUIRED", "next_steps": ["obtain a fresh preview token"]})
            return {"jsonrpc": "2.0", "id": 1, "result": {
                "content": [], "isError": not accepted, "structuredContent": structured}}

    class UnitStepDb:
        def cursor(self):
            return self
        def execute(self, sql):
            require(sql == "SELECT 1 FROM DUAL", "unit replay reread used unexpected SQL")
            return self
        def fetchall(self):
            return [(1,)]

    replay_case = {"case_id": "w4_selftest_token_replay", "tool": "oracle_execute",
                   "level": "READ_WRITE", "transports": ["stdio"], "requires": [], "setup": [],
                   "steps": [
                       {"tool": "oracle_preview_sql", "arguments": {"sql": "UPDATE T SET X = 1"},
                        "expect": {"json_subset": {"execute_confirmation": {}}},
                        "capture": {"token": "/execute_confirmation/confirm"}},
                       {"tool": "oracle_execute",
                        "arguments": {"sql": "UPDATE T SET X = 1", "commit": True, "confirm": "${cap:token}"},
                        "expect": {"json_subset": {"committed": True}}},
                       {"db_reread": [{"sql": "SELECT 1 FROM DUAL", "rows": [[1]]}]}],
                   "call": {"arguments": {"sql": "UPDATE T SET X = 1", "commit": True,
                                          "confirm": "${cap:token}"}},
                   "expect": {"error_class": "CHALLENGE_REQUIRED"},
                   "db_reread": [], "audit_expect": [],
                   "on_unsupported": {"error_class": "CHALLENGE_REQUIRED"}}
    validate_case(replay_case, "selftest")

    def step_row(stub, case):
        return run_case(stub, case, "stdio", "free23", set(), UnitStepDb(), BarrierPool(),
                        Path("unused"), Path("unused"), {})

    honest = StepStub()
    honest_row = step_row(honest, replay_case)
    require(honest_row["verdict"] == "pass" and honest.executions == 2
            and honest.sent[-1]["arguments"]["confirm"] == "tok-synthetic-1",
            "multi-step replay case did not run preview, apply and replay with the captured token")
    print(compact({"selftest": "multi_step_token_replay_refused", "verdict": "pass"}))

    def step_failed(label, stub, case):
        row = step_row(stub, case)
        require(row["verdict"] == "fail", f"selftest accepted planted {label}")
        print(compact({"selftest": label, "verdict": "rejected",
                       "detail": row["verification_failure"]["detail"][:80]}))

    step_failed("replayed_token_accepted", StepStub(replay_accepted=True), replay_case)
    wrong_step = json.loads(json.dumps(replay_case))
    wrong_step["steps"][1]["expect"] = {"json_subset": {"committed": False}}
    step_failed("wrong_step_expectation", StepStub(), wrong_step)
    missing_pointer = json.loads(json.dumps(replay_case))
    missing_pointer["steps"][0]["capture"] = {"token": "/execute_confirmation/absent"}
    step_failed("missing_capture_pointer", StepStub(), missing_pointer)
    expiry_case = {**replay_case, "case_id": "w4_selftest_expiry",
                   "steps": [{"wait_level": "READ_ONLY", "deadline_seconds": 1}],
                   "call": {"arguments": {"sql": "UPDATE T SET X = 1"}},
                   "expect": {"json_subset": {"committed": True}}}
    validate_case(expiry_case, "selftest")
    step_failed("level_never_reached", StepStub(status_level="READ_WRITE"), expiry_case)
    early_capture = json.loads(json.dumps(replay_case))
    early_capture["steps"][0]["arguments"]["sql"] = "${cap:token}"
    rejected("capture_used_before_recorded", lambda: validate_case(early_capture, "selftest"))
    rejected("unknown_profile_variant", lambda: validate_case(
        {**replay_case, "profile_variant": "writable_everything"}, "selftest"))
    rejected("protected_profile_elevated", lambda: validate_case(
        {**replay_case, "profile_variant": "protected"}, "selftest"))
    class ParallelStub:
        def __init__(self):
            self.next_session = 0

        def new_session(self):
            self.next_session += 1
            return f"session-{self.next_session}"

        def session_rpc(self, session_id, method, params):
            return {"jsonrpc": "2.0", "id": 2, "result": {"content": [],
                    "isError": False, "structuredContent": {"rows": [[1]]}}}

    parallel_case = {"case_id": "w4_selftest_parallel", "tool": "oracle_query",
                     "level": "READ_ONLY",
                     "call": {"parallel": [
                         {"arguments": {}, "expect": {"rows": [[1]]}},
                         {"arguments": {}, "expect": {"rows": [[1]]}}]}}
    parallel_stub = ParallelStub()
    parallel_reply = parallel_http_call(parallel_stub, parallel_case, BarrierPool())
    verify_expect({"json_subset": {"parallel": [{"rows": [[1]]}, {"rows": [[1]]}]}},
                  parallel_reply)
    require(parallel_stub.next_session == 2, "parallel call did not create two clients")
    class CancelStub:
        def __init__(self):
            self.next_id = 0
            self.started = threading.Event()
            self.released = threading.Event()
            self.notification = None

        def rpc(self, method, params):
            self.next_id += 1
            self.started.set()
            require(self.released.wait(5), "stub cancellation notification absent")
            return {"jsonrpc": "2.0", "id": self.next_id,
                    "result": {"content": [], "isError": True,
                               "structuredContent": {"error_class": "CANCELLED", "next_steps": ["retry a short read"]}}}

        def notify(self, method, params):
            self.notification = (method, params)
            self.released.set()

    cancel_stub = CancelStub()
    cancel_case = {"tool": "oracle_synthetic", "call": {
        "arguments": {}, "cancel_marker": "W4MARK_123456789ABC"}}
    cancelled = cancelled_call(
        cancel_stub, cancel_case, object(),
        marker_probe=lambda _connection, _marker: int(cancel_stub.started.is_set()))
    require(tool_payload(cancelled)["structuredContent"]["error_class"] == "CANCELLED"
            and cancel_stub.notification == (
                "notifications/cancelled", {"requestId": 1,
                                            "reason": "synthetic W4 cancellation"}),
            "cancellation did not wait for marker and send bound request id")
    rejected("cancel_barrier_without_marked_call", lambda: validate_case(
        {**replay_case, "call": {"arguments": {}, "cancel_barrier": "W4PIPE_SELFTEST"}},
        "selftest"))
    rejected("cancel_audit_without_marked_call", lambda: validate_case(
        {**replay_case, "call": {"arguments": {}, "cancel_audit": True}},
        "selftest"))
    rejected("lock_sql_without_marked_call", lambda: validate_case(
        {**replay_case, "call": {"arguments": {}, "lock_sql": "UPDATE T SET X = 1"}},
        "selftest"))
    rejected("cancel_mutation_audit_without_marked_mutation", lambda: validate_case(
        {**replay_case, "call": {"arguments": {}, "cancel_marker": "W4MARK_123456789ABC",
                                   "cancel_mutation_audit": True}},
        "selftest"))
    rejected("cancel_after_completion_without_committed_mutation", lambda: validate_case(
        {**replay_case, "call": {"arguments": {}, "cancel_after_completion": True}},
        "selftest"))
    rejected("goldens_not_exactly_two", lambda: verify_expect_shape(
        {"goldens": ["issue49-cancel-read.free23.json"]}))
    rejected("missing_positive_case", lambda: verify_coverage({"oracle_query": {}}, []))
    rejected("uncovered_canonical_without_prefix", lambda: verify_coverage({"new_tool": {}}, []))
    api = sys.modules[__name__]
    descriptors = {"query": {}, "oracle_capabilities": {}}
    document = {"ok": True, "tools": [{"name": "query", "argument_aliases": [], "alias_of": None}]}
    aliases.registry_index(api, descriptors, document)
    rejected("unregistered_served_tool", lambda: aliases.registry_index(
        api, {**descriptors, "planted_unregistered": {}}, document))
    manifest_enforcement_integration()
    left, right = [], []
    pool = BarrierPool()
    one = threading.Thread(target=lambda: left.append(pool.wait("ordered", 2)))
    two = threading.Thread(target=lambda: right.append(pool.wait("ordered", 2)))
    one.start(); two.start(); one.join(5); two.join(5)
    require(not one.is_alive() and not two.is_alive() and len(left) == len(right) == 1,
            "concurrent barrier failed")
    print("selftest: pass")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--ci-summary", type=Path, help="validate W4 disposition and write CI pass/skip summary")
    parser.add_argument("--ci-verdict", type=Path,
                        help="CI verdict step: check results, JSONL, release manifest (both transports) and summarize")
    parser.add_argument("--shard", choices=W4_SHARDS,
                        help="run or validate one exhaustive partition of the generated case manifest")
    parser.add_argument("--merge-shards", nargs="+", type=Path,
                        help="validate every shard and merge their disjoint, exhaustive results")
    parser.add_argument("--merged-results", type=Path, help="merged destination named results.json")
    parser.add_argument("--manifest-enforcement-integration", action="store_true")
    parser.add_argument("--lane", choices=("offline", "free23", "xe18", "xe21"))
    parser.add_argument("--transport", choices=("stdio", "http"),
                        help="run (or, with --ci-verdict, check) one transport only; default both")
    parser.add_argument("--manifest-units-only", type=Path, metavar="LOG",
                        help="run the release-manifest Rust units once and write their combined log")
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--binary-source-sha", help="verified source revision of an external binary")
    parser.add_argument("--diagnostics-pack-licensed", action="store_true",
                        help="explicitly attest Diagnostics Pack licensing for the disposable lab before AWR reads")
    parser.add_argument("--metadata-reachability-probe", action="store_true")
    parser.add_argument("--metadata-pool", action="store_true",
                        help="use the same two-slot metadata pool for baseline/off/on proofs")
    parser.add_argument("--metadata-read-only-transaction", choices=("on", "off"),
                        help="explicit profile option; on implies --metadata-pool, off preserves pool selection")
    parser.add_argument("--alias-contracts-only", action="store_true",
                        help="run generated aliases, compatibility wrappers and W3 contracts only")
    parser.add_argument("--contract-only", action="store_true",
                        help="run generated W3 contracts without the release manifest")
    parser.add_argument("--case", action="append",
                        help="run one named live case (repeatable); scoped run skips broad manifest and contract gates")
    parser.add_argument("--coverage-report", action="store_true")
    parser.add_argument("--cargo-test-log", type=Path, action="append", default=[])
    args = parser.parse_args()
    if args.metadata_read_only_transaction is not None:
        args.metadata_pool = args.metadata_pool or args.metadata_read_only_transaction == "on"
        args.metadata_read_only_transaction = args.metadata_read_only_transaction == "on"
    try:
        require(not args.shard or (args.lane in {"free23", "xe18", "xe21"} and args.transport
                and not any((args.case, args.contract_only, args.alias_contracts_only, args.coverage_report))),
                "--shard requires one live transport and the full manifest")
        require(sum(bool(value) for value in (args.case, args.contract_only, args.alias_contracts_only)) <= 1, "--case, --contract-only and --alias-contracts-only are exclusive")
        require(not args.binary_source_sha or re.fullmatch(r"[0-9a-f]{40}", args.binary_source_sha),
                "--binary-source-sha needs a full Git SHA")
        if args.merge_shards:
            require(args.lane and args.transport and args.merged_results and not args.shard,
                    "--merge-shards needs --lane, --transport and --merged-results")
            merge_shards(args.merge_shards, args.merged_results, args.lane, args.transport,
                         Path(os.environ["GITHUB_STEP_SUMMARY"]), Path(os.environ["GITHUB_OUTPUT"]))
        elif args.ci_verdict:
            require(args.lane, "--ci-verdict needs --lane")
            ci_verdict(args.ci_verdict, args.lane, Path(os.environ["GITHUB_STEP_SUMMARY"]),
                       Path(os.environ["GITHUB_OUTPUT"]), args.transport, args.shard)
        elif args.manifest_units_only:
            manifest_units_only(args.manifest_units_only)
        elif args.ci_summary:
            ci_summary(args.ci_summary, Path(os.environ["GITHUB_STEP_SUMMARY"]),
                       Path(os.environ["GITHUB_OUTPUT"]))
        elif args.selftest:
            selftest()
        elif args.metadata_reachability_probe:
            metadata_pool_reachability_probe(args)
        elif args.manifest_enforcement_integration:
            manifest_enforcement_integration()
        elif args.lane == "offline":
            plsql.run_offline(sys.modules[__name__], args)
        else:
            require(args.lane, "--lane is required for a live run")
            run_lane(args)
    except (DriverError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"w4 driver: FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
