#!/usr/bin/env bash
# Tier-C release runner (bead .9.2). Runs the W4 suite on each rig lane in
# sequence against the checked-out SHA and writes
#   target/e2e/tier_c/<sha>/summary.json
#   {sha, tree_dirty, binary_sha256, lanes, clients}
# for the release proof (T5.5). Lanes run one at a time (memory discipline);
# each is brought up by scripts/rig/oracle_l1.sh first. The Always-Free ADB
# lane belongs to the W9 harness (T9.1) and is recorded as delegated.
#
# --check <summary.json> --sha <sha> is the fail-closed consumer used by
# scripts/local_release_gate.sh and the release rehearsal: it passes only a
# clean-tree summary for that exact SHA where XE 18, XE 21 and FREE 23ai each
# passed. Its JSON output is the sanitized W4 portion of the release proof.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

fail() {
  echo "tier-c: $*" >&2
  exit 1
}

usage() {
  echo "Usage: scripts/rig/tier_c.sh --sha <sha> [--lane xe18|xe21|free23]... [--dry-run]"
  echo "       scripts/rig/tier_c.sh --check <summary.json> --sha <sha>"
  echo "       scripts/rig/tier_c.sh --check-release-proof <results.json> --sha <sha>"
  echo "       scripts/rig/tier_c.sh --selftest"
}

check_summary() {
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$ROOT/scripts/e2e/w4" python3 - "$1" "$2" "${3:-summary}" <<'PY'
import json, re, sys
from driver import DriverError, verify_tier_c_skips
path, sha, kind = sys.argv[1:]
try:
    with open(path) as source:
        summary = json.load(source)
    if kind == "proof":
        if summary["tested_candidate_sha"] != sha:
            sys.exit("tier-c check: release proof names another candidate")
        summary = summary["tier_c"]["w4"]
except (OSError, ValueError, KeyError, TypeError) as exc:
    sys.exit(f"tier-c check: unreadable summary {path}: {exc}")
if not isinstance(summary, dict) or not isinstance(summary.get("lanes"), list):
    sys.exit("tier-c check: expected a W4 summary with lane results")
problems = []
if not re.fullmatch(r"[a-f0-9]{40}", sha) or summary.get("sha") != sha:
    problems.append(f"summary is for {summary.get('sha')!r}, not {sha}")
if summary.get("tree_dirty") is not False:
    problems.append("summary was produced on a dirty tree")
binary_hash = summary.get("binary_sha256")
if not isinstance(binary_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", binary_hash):
    problems.append("missing candidate binary digest")
rows = summary.get("lanes", [])
if not all(isinstance(row, dict) and isinstance(row.get("lane"), str) for row in rows):
    sys.exit("tier-c check: invalid lane row")
lanes = {row.get("lane"): row for row in rows}
local_lanes = ("xe18", "xe21", "free23")
checked_lanes = []
if len(lanes) != len(rows) or set(lanes) - {*local_lanes, "adb"}:
    problems.append("unexpected or duplicate tier-C lane")
for lane in local_lanes:
    row = lanes.get(lane)
    if row is None:
        problems.append(f"lane {lane} is missing")
        continue
    skips = row.get("optional_skips")
    if (row.get("verdict") != "pass" or type(row.get("cases_total")) is not int
            or type(row.get("cases_passed")) is not int or row["cases_passed"] <= 0
            or type(row.get("cases_failed")) is not int or row["cases_failed"] != 0
            or not isinstance(skips, list) or row["cases_total"] != row["cases_passed"] + len(skips)):
        problems.append(f"lane {lane} did not pass: {row.get('verdict')} {row.get('reason', '')}".rstrip())
        continue
    try:
        verify_tier_c_skips(lane, skips, row.get("capabilities"))
    except DriverError as exc:
        problems.append(str(exc))
        continue
    projection = {k: row[k] for k in ("lane", "cases_total", "cases_passed", "cases_failed", "verdict", "optional_skips")}
    if skips:
        projection["capabilities"] = row["capabilities"]
    checked_lanes.append(projection)
if (summary.get("clients") or {}).get("verdict") != "pass":
    problems.append("client snippet proofs did not pass")
if problems:
    sys.exit("tier-c check: FAIL: " + "; ".join(problems))
# The tag gate consumes only the checked W4 fields, never client commands,
# paths or lab details. The projection is itself checked by this same reader.
print(json.dumps({"sha": sha, "tree_dirty": False, "binary_sha256": binary_hash,
                  "clients": {"verdict": "pass"},
                  "lanes": checked_lanes}, sort_keys=True))
PY
}

lane_result() {
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$ROOT/scripts/e2e/w4" python3 - "$@" <<'PY'
import json, sys
from driver import DriverError, verify_tier_c_skips
path, lane, head, binary_hash, up_ok, w4_ok = sys.argv[1:]
row = {"lane": lane, "version": None, "cases_total": 0, "cases_failed": 0, "verdict": "fail"}
if up_ok != "1":
    row["reason"] = "lane_up_failed"
else:
    try:
        results = json.load(open(path))
    except (OSError, ValueError):
        results = None
    if (results is None or results.get("checkout_sha") != head or results.get("binary_source_sha") != head
            or results.get("binary_sha256") != binary_hash or results.get("lane") != lane):
        row["reason"] = "no_w4_results_for_this_candidate_binary_and_lane"
    else:
        cases = results.get("cases", [])
        row["cases_total"] = len(cases)
        row["cases_passed"] = sum(case.get("verdict") == "pass" for case in cases)
        row["cases_failed"] = sum(case.get("verdict") not in {"pass", "skip"} for case in cases)
        skips = [{"case_id": case.get("case_id"), "transport": case.get("transport"),
                  "code": case.get("skip_reason", {}).get("code")}
                 for case in cases if case.get("verdict") == "skip"]
        row["optional_skips"] = skips
        capabilities = results.get("capabilities", [])
        if skips:
            row["capabilities"] = capabilities
        versions = [c for c in capabilities if c.startswith("version:")]
        row["version"] = versions[0].split(":", 1)[1] if versions else None
        try:
            verify_tier_c_skips(lane, skips, capabilities)
        except DriverError as exc:
            row["reason"] = str(exc)
        else:
            if (w4_ok == "1" and results.get("verdict") == ("skip" if skips else "pass")
                    and row["cases_passed"] > 0 and row["cases_failed"] == 0):
                row["verdict"] = "pass"
        if w4_ok != "1":
            row["reason"] = "w4_run_failed"
print(json.dumps(row, sort_keys=True))
PY
}

selftest() {
  local dir sha
  dir="$ROOT/target/e2e/tier_c/selftest"
  mkdir -p "$dir"
  sha="$(printf '%040d' 7)"
  python3 - "$dir" "$sha" <<'PY'
import copy, json, sys
from pathlib import Path
dir, sha = Path(sys.argv[1]), sys.argv[2]
good = {"sha": sha, "tree_dirty": False, "binary_sha256": "a" * 64, "clients": {"verdict": "pass", "clients": []},
        "lanes": [{"lane": lane, "version": None, "cases_total": 3, "cases_passed": 3, "cases_failed": 0,
                   "optional_skips": [], "verdict": "pass"}
                  for lane in ("xe18", "xe21", "free23")]
        + [{"lane": "adb", "verdict": "delegated"}]}
def variant(name, mutate):
    value = copy.deepcopy(good)
    mutate(value)
    (dir / f"{name}.json").write_text(json.dumps(value))
variant("good", lambda v: None)
variant("missing_lane", lambda v: v["lanes"].pop(1))
variant("failed_lane", lambda v: v["lanes"][2].update(verdict="fail", cases_failed=1))
variant("dry_run_lane", lambda v: v["lanes"][0].update(verdict="dry_run", cases_total=0))
variant("empty_lane", lambda v: v["lanes"][0].update(cases_total=0))
variant("other_sha", lambda v: v.update(sha="f" * 40))
variant("dirty_tree", lambda v: v.update(tree_dirty=True))
variant("client_fail", lambda v: v["clients"].update(verdict="fail"))
variant("wrong_count_type", lambda v: v["lanes"][0].update(cases_total=True))
variant("duplicate_lane", lambda v: v["lanes"].append(v["lanes"][0]))
variant("missing_binary", lambda v: v.pop("binary_sha256"))
(dir / "truncated.json").write_text(json.dumps(good)[:-20])
PY
  check_summary "$dir/good.json" "$sha" >/dev/null || fail "selftest: a passing summary was refused"
  local name
  for name in missing_lane failed_lane dry_run_lane empty_lane other_sha dirty_tree client_fail wrong_count_type duplicate_lane missing_binary truncated absent; do
    if check_summary "$dir/$name.json" "$sha" >/dev/null 2>&1; then
      fail "selftest: accepted $name"
    fi
  done
  local digest
  digest="$(printf '%064d' 1)"
  jq -n --arg sha "$sha" --arg digest "$digest" '{
    checkout_sha: $sha, binary_source_sha: $sha, binary_sha256: $digest, lane: "xe18",
    verdict: "pass", cases: [{verdict:"pass"}]}' >"$dir/result.json"
  lane_result "$dir/result.json" xe18 "$sha" "$digest" 1 1 | jq -e '.verdict == "pass"' >/dev/null
  for field in checkout_sha binary_source_sha binary_sha256 lane; do
    jq --arg field "$field" '.[$field] = "different"' "$dir/result.json" >"$dir/changed.json"
    lane_result "$dir/changed.json" xe18 "$sha" "$digest" 1 1 | jq -e '.verdict == "fail"' >/dev/null ||
      fail "selftest: accepted a lane result with a different $field"
  done
  # A lane may report a manifest-declared missing licence alongside passing cases.
  jq '.verdict = "skip" | .capabilities = ["version:18", "edition:XE"] |
      .cases += [{case_id:"w4_diagnostics_licensed_profile_serves_awr", transport:"http", verdict:"skip",
                  skip_reason:{code:"AWR_LICENSE_NOT_ATTESTED"}}]' "$dir/result.json" >"$dir/optional-result.json"
  lane_result "$dir/optional-result.json" xe18 "$sha" "$digest" 1 1 >"$dir/optional-lane.json"
  jq -e '.verdict == "pass" and .cases_passed == 1 and (.optional_skips | length) == 1' "$dir/optional-lane.json" >/dev/null
  jq --slurpfile lane "$dir/optional-lane.json" '.lanes[0] = $lane[0]' "$dir/good.json" >"$dir/optional.json"
  check_summary "$dir/optional.json" "$sha" | jq -e '.lanes[0].optional_skips[0].code == "AWR_LICENSE_NOT_ATTESTED"' >/dev/null
  local fault
  for fault in '.optional_skips[0].code = "AWR_NO_SNAPSHOTS"' '.capabilities += ["licence:AWR"]' \
      '.optional_skips[0].transport = "unknown"' 'del(.capabilities)' '.optional_skips = []' \
      '.optional_skips += .optional_skips | .cases_total += 1'; do
    jq ".lanes[0] |= ($fault)" "$dir/optional.json" >"$dir/invalid-skip.json"
    if check_summary "$dir/invalid-skip.json" "$sha" >/dev/null 2>&1; then
      fail "selftest: accepted invalid tier-C skip: $fault"
    fi
  done
  jq '.cases[1].skip_reason.code = "AWR_NO_SNAPSHOTS"' "$dir/optional-result.json" >"$dir/runtime-skip.json"
  lane_result "$dir/runtime-skip.json" xe18 "$sha" "$digest" 1 1 | jq -e '.verdict == "fail"' >/dev/null ||
    fail "selftest: runtime-discovered skip passed the tier-C runner"
  echo "tier-c selftest: passing summary accepted and incomplete summaries refused"
}

sha=''
dry_run=0
check=''
kind=summary
lanes=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --check|--check-release-proof)
      [ "$#" -ge 2 ] || fail "--check requires a summary path"
      if [ "$1" = --check-release-proof ]; then kind=proof; fi
      check="$2"
      shift 2
      ;;
    --selftest)
      selftest
      exit 0
      ;;
    --sha)
      [ "$#" -ge 2 ] || fail "--sha requires a value"
      sha="$2"
      shift 2
      ;;
    --lane)
      [ "$#" -ge 2 ] || fail "--lane requires a value"
      case " ${lanes[*]} " in *" $2 "*) fail "duplicate lane: $2" ;; esac
      case "$2" in xe18 | xe21 | free23) lanes+=("$2") ;; *) fail "unknown lane: $2" ;; esac
      shift 2
      ;;
    --dry-run)
      dry_run=1
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *) fail "unknown argument: $1" ;;
  esac
done
[ -n "$sha" ] || { usage >&2; exit 2; }
if [ -n "$check" ]; then
  check_summary "$check" "$sha" "$kind"
  exit 0
fi
[ "${#lanes[@]}" -gt 0 ] || lanes=(xe18 xe21 free23)

# Results are only meaningful for the tree they ran on: --sha must name HEAD.
head="$(git rev-parse HEAD)"
[ "$sha" = "$head" ] || fail "--sha must be the full checked-out candidate SHA ($head)"
tree_dirty=false
[ -z "$(git status --porcelain --untracked-files=no)" ] || tree_dirty=true

out_dir="$ROOT/target/e2e/tier_c/$head"
if [ "${#lanes[@]}" -ne 3 ]; then out_dir="$out_dir/selected-$(IFS=-; echo "${lanes[*]}")"; fi
if [ "$dry_run" = 1 ]; then out_dir="$out_dir/dry-run"; fi
mkdir -p "$out_dir"
# A failed/interrupted rerun must not leave the previous green summary available.
printf '{"sha":"%s","verdict":"incomplete"}\n' "$head" >"$out_dir/summary.json"
client_binary="${CARGO_TARGET_DIR:-$ROOT/target}/release/oraclemcp"
binary_hash=''
if [ "$dry_run" != 1 ]; then
  [ "$tree_dirty" = false ] || fail "tier-C requires a clean candidate checkout"
  cargo build --locked --release -p oraclemcp --bin oraclemcp --features dashboard-bundle
  binary_hash="$(sha256sum "$client_binary" | cut -d ' ' -f1)"
  [ "$(git rev-parse HEAD)" = "$head" ] || fail "candidate changed while building W4 binary"
fi
rows="$out_dir/lanes.jsonl"
: >"$rows"

for lane in "${lanes[@]}"; do
  echo "tier-c: lane=$lane up"
  if [ "$dry_run" = 1 ]; then
    printf '{"lane":"%s","version":null,"cases_total":0,"cases_failed":0,"verdict":"dry_run"}\n' "$lane" >>"$rows"
    continue
  fi
  up_ok=1
  bash "$ROOT/scripts/rig/oracle_l1.sh" up --lane "$lane" --log >"$out_dir/$lane.up.log" 2>&1 || up_ok=0
  w4_ok=0
  if [ "$up_ok" = 1 ]; then
    echo "tier-c: lane=$lane W4"
    w4_ok=1
    ORACLEMCP_LIVE_XE=1 bash "$ROOT/scripts/e2e/w4.sh" --lane "$lane" --log \
      --binary "$client_binary" --binary-source-sha "$head" >"$out_dir/$lane.w4.log" 2>&1 || w4_ok=0
    if [ "$w4_ok" = 1 ]; then
      GITHUB_OUTPUT="$out_dir/$lane.verdict" GITHUB_STEP_SUMMARY="${GITHUB_STEP_SUMMARY:-$out_dir/$lane.summary.md}" \
        python3 "$ROOT/scripts/e2e/w4/driver.py" --ci-verdict "$ROOT/target/e2e/w4/$lane/results.json" \
          --lane "$lane" >>"$out_dir/$lane.w4.log" 2>&1 || w4_ok=0
    fi
  fi
  lane_result "$ROOT/target/e2e/w4/$lane/results.json" "$lane" "$head" "$binary_hash" "$up_ok" "$w4_ok" >>"$rows"
done

client_summary="$out_dir/clients.json"
client_exit=1
if [ "$dry_run" != 1 ]; then
  echo "tier-c: real MCP client snippet proofs"
  client_exit=0
  PYTHONDONTWRITEBYTECODE=1 python3 "$ROOT/scripts/rig/client_snippets.py" \
    --binary "$client_binary" --summary-file "$client_summary" || client_exit=$?
fi

if [ "$dry_run" != 1 ] && [ "$(sha256sum "$client_binary" | cut -d ' ' -f1)" != "$binary_hash" ]; then
  fail "candidate binary changed during tier-C verification"
fi
if [ "$(git rev-parse HEAD)" != "$head" ] || [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  tree_dirty=true
fi
python3 - "$rows" "$out_dir/summary.json" "$head" "$tree_dirty" "$binary_hash" "$client_summary" "$client_exit" <<'PY'
import json, sys
rows_path, summary_path, head, dirty, binary_hash, client_summary_path, client_exit = sys.argv[1:]
lanes = [json.loads(line) for line in open(rows_path) if line.strip()]
lanes.append({"lane": "adb", "verdict": "delegated", "reason": "Always-Free ADB runs in the W9 harness (T9.1)"})
try:
    clients = json.load(open(client_summary_path))
except (OSError, ValueError):
    clients = {"clients": [], "verdict": "fail", "reason": "client_proof_runner_failed_without_summary"}
else:
    records = clients.get("clients", [])
    clients["verdict"] = "fail" if client_exit != "0" or any(row.get("status") == "fail" for row in records) else "pass"
summary = {"sha": head, "tree_dirty": dirty == "true", "binary_sha256": binary_hash, "lanes": lanes, "clients": clients}
with open(summary_path, "w") as handle:
    json.dump(summary, handle, indent=2, sort_keys=True)
    handle.write("\n")
print(json.dumps(summary, sort_keys=True))
PY
echo "tier-c: wrote $out_dir/summary.json"
if [ "$dry_run" != 1 ]; then
  if [ "${#lanes[@]}" -eq 3 ]; then
    check_summary "$out_dir/summary.json" "$head"
  else
    jq -e '.tree_dirty == false and .clients.verdict == "pass" and
      all(.lanes[] | select(.lane != "adb"); .verdict == "pass")' "$out_dir/summary.json" >/dev/null
  fi
fi
