#!/usr/bin/env bash
# Hermetic contracts for CI fixture pins and the release-container build context.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:---static}"

fail() {
  echo "container-supply-chain-contract-test: $*" >&2
  exit 1
}

context_inventory() {
  printf '%s\n' \
    '# syntax=docker/dockerfile:1@sha256:87999aa3d42bdc6bea60565083ee17e86d1f3339802f543c0d03998580f9cb89' \
    'FROM scratch' \
    'COPY . /context' |
    docker buildx build --progress=quiet -f - --output=type=tar,dest=- "$ROOT" |
    tar -tf -
}

case "$MODE" in
  --static | --context) ;;
  --compile-inputs)
    [ "$#" = 2 ] || fail "--compile-inputs requires the release executable's Cargo dep-info file"
    inventory="$(context_inventory)"
    python3 - "$ROOT" "$2" "$inventory" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1]).resolve()
# Cargo's final binary dependency rule includes rustc's expanded include_str!
# and include_bytes! inputs from every local dependency under the build's cfgs.
rule = pathlib.Path(sys.argv[2]).read_text().replace("\\\n", " ").strip()
output, separator, inputs = rule.partition(": ")
if not separator or pathlib.Path(output).name != "oraclemcp" or "\n" in inputs:
    raise SystemExit("expected Cargo's single oraclemcp binary dependency rule")
required = {
    (root / name.replace(r"\ ", " ")).resolve().relative_to(root).as_posix()
    for name in re.split(r"(?<!\\) +", inputs) if name
}
if "crates/oraclemcp/src/main.rs" not in required:
    raise SystemExit("release dep-info is missing the oraclemcp entry point")
files = {p.removeprefix("context/") for p in sys.argv[3].splitlines() if p.startswith("context/")}
missing = sorted(required - files)
if missing:
    raise SystemExit("release compile inputs missing from Docker context:\n" + "\n".join(missing))
print(f"Docker context contains all {len(required)} release compile inputs")
PY
    exit 0 ;;
  *) fail "usage: $0 [--static|--context|--compile-inputs DEPFILE]" ;;
esac

python3 - "$ROOT" <<'PY'
from __future__ import annotations

import importlib.util
import pathlib
import re
import sys
from unittest.mock import patch

root = pathlib.Path(sys.argv[1])
ci = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
release = (root / ".github/workflows/release.yml").read_text(encoding="utf-8")
docker_recovery = (root / ".github/workflows/docker.yml").read_text(encoding="utf-8")
dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
dockerignore = (root / ".dockerignore").read_text(encoding="utf-8")
operations = (root / "docs/operations.md").read_text(encoding="utf-8")
python_lock = (root / "containers/python-oracledb-requirements.lock").read_text(encoding="utf-8")
# README is intentionally not a supply-chain proof surface; the container
# contract is enforced against Dockerfile/.dockerignore/docs/operations.md.

PSSA_VERSION = "1.25.0"
PYTHON_ORACLEDB_VERSION = "4.0.2"
ORACLE_SERVICE = (
    "gvenzl/oracle-free:23-slim@sha256:"
    "fbbd3023d5abc33e36d3814816e6fd740e8efabeaa70cf470ddeab5874a3f6f8"
)
BUILDER_IMAGE = (
    "rust:1.88.0-slim-bookworm@sha256:"
    "38bc5a86d998772d4aec2348656ed21438d20fcdce2795b56ca434cf21430d89"
)
RUNTIME_IMAGE = (
    "debian:bookworm-slim@sha256:"
    "3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251"
)
DOCKERFILE_FRONTEND = (
    "# syntax=docker/dockerfile:1@sha256:"
    "87999aa3d42bdc6bea60565083ee17e86d1f3339802f543c0d03998580f9cb89"
)
def require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def service_images(workflow: str) -> list[str]:
    images: list[str] = []
    lines = workflow.splitlines()
    index = 0
    while index < len(lines):
        match = re.match(r"^(\s*)services:\s*(?:#.*)?$", lines[index])
        if match is None:
            index += 1
            continue
        services_indent = len(match.group(1))
        index += 1
        while index < len(lines):
            line = lines[index]
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            if stripped and not stripped.startswith("#") and indent <= services_indent:
                break
            image = re.match(r"^\s*image:\s*([^\s#]+)", line)
            if image is not None:
                images.append(image.group(1))
            index += 1
    return images


def validate_ci(workflow: str) -> None:
    require(
        f'  PSSCRIPTANALYZER_VERSION: "{PSSA_VERSION}"' in workflow,
        "PSScriptAnalyzer policy version is not exact",
    )
    require(
        workflow.count("PSSCRIPTANALYZER_VERSION") == 3,
        "PSScriptAnalyzer policy is missing or overridden outside the reviewed uses",
    )
    pssa_installs = re.findall(r"^\s*Install-Module PSScriptAnalyzer.*$", workflow, re.MULTILINE)
    require(len(pssa_installs) == 1, "expected one PSScriptAnalyzer install")
    require(
        "-Repository PSGallery -RequiredVersion $env:PSSCRIPTANALYZER_VERSION" in pssa_installs[0],
        "PSScriptAnalyzer install is not RequiredVersion-bound",
    )
    require(
        "Import-Module PSScriptAnalyzer -RequiredVersion $requiredPssaVersion -Force" in workflow,
        "PSScriptAnalyzer import is not RequiredVersion-bound",
    )
    require(
        "$loadedPssaVersions.Count -ne 1 -or $loadedPssaVersions[0] -ne $requiredPssaVersion"
        in workflow,
        "loaded PSScriptAnalyzer version is not asserted",
    )

    require(
        f'  PYTHON_ORACLEDB_VERSION: "{PYTHON_ORACLEDB_VERSION}"' in workflow,
        "python-oracledb fixture policy version is not exact",
    )
    jobs = dict(re.findall(
        r"^  (?P<name>[A-Za-z0-9_-]+):\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n|\Z)",
        workflow,
        re.MULTILINE | re.DOTALL,
    ))
    oracledb_jobs = {
        name: body for name, body in jobs.items()
        if "python3 -m pip install" in body and "oracledb" in body
    }
    require(oracledb_jobs, "CI has no python-oracledb fixture installation")
    require(
        workflow.count("PYTHON_ORACLEDB_VERSION") == len(oracledb_jobs) + 1,
        "python-oracledb policy is missing or overridden outside its fixture jobs",
    )
    for name, body in oracledb_jobs.items():
        require(
            "--require-hashes --dest \"$wheelhouse\" -r containers/python-oracledb-requirements.lock" in body,
            f"{name} does not download python-oracledb from the committed hash lock",
        )
        require(
            "--no-index" in body
            and "--find-links \"$wheelhouse\" --require-hashes" in body
            and "-r containers/python-oracledb-requirements.lock" in body,
            f"{name} does not install python-oracledb from its hash-verified wheelhouse",
        )
        require(
            'test "$(python3 -c' in body and '"3.12"' in body,
            f"{name} does not pin the Python fixture interpreter to the wheel-lock platform",
        )
        require(
            'expected = os.environ["PYTHON_ORACLEDB_VERSION"]' in body
            and "if oracledb.__version__ != expected:" in body,
            f"{name} does not assert the loaded python-oracledb version",
        )

    images = service_images(workflow)
    require(images, "workflow has no service image to lint")
    require(ORACLE_SERVICE in images, "reviewed Oracle service digest is missing")
    for image in images:
        require(
            re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", image) is not None,
            f"service image is not digest-pinned: {image}",
        )
    sensitive_job = re.search(
        r"^  sensitive-data:\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n)",
        workflow,
        re.MULTILINE | re.DOTALL,
    )
    require(sensitive_job is not None, "sensitive-data CI job is missing")
    sensitive_body = sensitive_job.group("body")
    require("needs: web-build" in sensitive_body, "context proof does not consume the reviewed dashboard build")
    require(
        "name: oraclemcp-dashboard-dist" in sensitive_body
        and "path: web/dist" in sensitive_body,
        "context proof does not restore the reviewed dashboard bundle",
    )
    require(
        "bash tests/container_supply_chain_contract_test.sh --context" in sensitive_body,
        "sensitive-data CI does not run the Docker context inventory proof",
    )
    feature_job = re.search(
        r"^  plsql-intelligence:\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n)",
        workflow,
        re.MULTILINE | re.DOTALL,
    )
    require(feature_job is not None, "required PL/SQL feature job is missing")
    feature_body = feature_job.group("body")
    require("continue-on-error" not in feature_body, "PL/SQL feature job is still advisory")
    require("cargo test -p oraclemcp --all-targets" in feature_body,
            "default engine-enabled feature tests are missing")
    require("cargo build -p oraclemcp --no-default-features" in feature_body,
            "engine-free opt-out binary build is missing")
    require("release_artifact_acceptance.py --binary target/debug/oraclemcp "
            "--target engine-free-linux --expect-engine false" in feature_body,
            "engine-free opt-out artifact surface is not checked")
    require("--no-default-features" in feature_body,
            "engine-free opt-out tests are missing")
    require("scripts/plsql_feature_lane_check.sh --selftest" in feature_body,
            "nine-tool registry check and negative selftest are missing")
    require("CARGO_PROFILE_TEST_DEBUG: \"0\"" in feature_body
            and "CARGO_PROFILE_TEST_CODEGEN_UNITS: \"16\"" in feature_body,
            "feature lane memory/codegen bounds are missing")


def validate_release(workflow: str) -> None:
    targets = {
        "x86_64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
        "aarch64-unknown-linux-gnu",
        "aarch64-unknown-linux-musl",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
        "x86_64-pc-windows-msvc",
    }
    build_matrix = re.search(r"^  build:\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n)",
                             workflow, re.MULTILINE | re.DOTALL)
    acceptance = re.search(r"^  artifact-acceptance:\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n)",
                           workflow, re.MULTILINE | re.DOTALL)
    require(build_matrix is not None and acceptance is not None,
            "release target build or artifact acceptance job is missing")
    require("--compile-inputs target/x86_64-unknown-linux-gnu/release/oraclemcp.d" in build_matrix.group("body"),
            "release Docker context is not compared with the GNU binary's compile inputs")
    for target in targets:
        require(target in build_matrix.group("body"), f"release build matrix misses {target}")
        require(target in acceptance.group("body"), f"release acceptance matrix misses {target}")
    require("scripts/antlr_codegen_release_gate.sh" in workflow,
            "release does not enforce the antlr-codegen gate")
    require("release_artifact_acceptance.py --binary" in acceptance.group("body"),
            "release archives are not executed on native runners")
    require(re.search(r"--expect-engine(?:=|\s+)false\b", workflow) is None,
            "release artifacts must require the engine-enabled surface")
    require("artifact-acceptance" in workflow, "release publish gates do not depend on archive acceptance")
    image = re.search(r"^  rehearsal-image:\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n)",
                      workflow, re.MULTILINE | re.DOTALL)
    require(image is not None, "release rehearsal image job is missing")
    image_job = image.group("body")
    for step in ('docker build --target runtime --iidfile "$RUNNER_TEMP/runtime.iid" .',
                 'image="$(cat "$RUNNER_TEMP/runtime.iid")"',
                 'release_artifact_acceptance.py --image "$image"'):
        require(step in image_job, f"release rehearsal image job lacks {step}")
    require("packages: write" not in image_job and "--push" not in image_job
            and "docker push" not in image_job, "rehearsal image may publish")
    for publisher in ("release", "publish-crates", "docker", "publish-mcp-registry"):
        job = re.search(rf"^  {publisher}:\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\n)",
                        workflow, re.MULTILINE | re.DOTALL)
        require(job is not None and "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/')"
                in job.group("body").split("    steps:", 1)[0],
                f"{publisher} must require a tag push; a manual dispatch can also target a tag")


def validate_docker_recovery(workflow: str) -> None:
    require("inputs.variant" not in workflow and "matrix.variant" not in workflow,
            "Docker recovery still selects a variant")
    require("-plsql-intelligence" not in workflow and "plsql-intelligence-latest" not in workflow,
            "separate PL/SQL image tag remains")
    require('target="runtime"' in workflow and 'expected_engine="true"' in workflow,
            "Docker recovery does not target the single engine-enabled runtime")


def validate_python_lock(source: str) -> None:
    expected_hashes = {
        "cffi": "c1453022f490d2459a11819d83ad1d586e9ff65a12ac3e705ffebd46d3685dcf",
        "cryptography": "ff838d62ec1bfce4f9ba7fa16f4a7b554cd8d0c299e6be37502161a660c84eef",
        "oracledb": "579f2c568433523a990cde5bea73c980d144754dc54d3ab2cd37efd670dc31d6",
        "pycparser": "b727414169a36b7d524c1c3e31839a521725078d7b2ff038656844266160a992",
        "typing-extensions": "481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8",
    }
    packages: dict[str, tuple[str, str]] = {}
    pending: str | None = None
    for raw in source.splitlines():
        line = raw.strip().rstrip("\\").strip()
        if not line or line.startswith("#"):
            continue
        package = re.fullmatch(r"([a-zA-Z0-9_-]+)==([0-9][a-zA-Z0-9.+!-]*)", line)
        digest = re.fullmatch(r"--hash=sha256:([0-9a-f]{64})", line)
        if package is not None:
            require(pending is None, f"package {pending} is missing a hash")
            pending = package.group(1).lower().replace("_", "-")
            packages[pending] = (package.group(2), "")
        elif digest is not None:
            require(pending is not None, "hash appears without a locked package")
            packages[pending] = (packages[pending][0], digest.group(1))
            pending = None
        else:
            raise AssertionError(f"invalid Python lock entry: {raw}")
    require(pending is None, f"package {pending} is missing a hash")
    require(set(packages) == {"cffi", "cryptography", "oracledb", "pycparser", "typing-extensions"},
            f"Python dependency closure drifted: {sorted(packages)}")
    require(all(digest for _, digest in packages.values()), "a Python dependency is not hash locked")
    require({name: digest for name, (_, digest) in packages.items()} == expected_hashes,
            "Python dependency wheel hash drifted from the reviewed lock")


def validate_dockerfile(source: str) -> None:
    require(
        source.startswith(DOCKERFILE_FRONTEND + "\n"),
        "Dockerfile frontend is not digest-pinned",
    )
    stages: set[str] = set()
    external: list[str] = []
    for match in re.finditer(
        r"^FROM(?:\s+--platform=\S+)?\s+(\S+)(?:\s+AS\s+(\S+))?\s*$",
        source,
        re.IGNORECASE | re.MULTILINE,
    ):
        image, alias = match.group(1), match.group(2)
        if image.lower() not in stages:
            external.append(image)
        if alias is not None:
            stages.add(alias.lower())
    require(external == [BUILDER_IMAGE, RUNTIME_IMAGE], f"unreviewed external FROM set: {external}")
    require(
        "rustup toolchain install nightly-2026-05-11 --profile minimal" in source,
        "pinned nightly toolchain is not installed in the digest-locked builder",
    )
    require("dnf " not in source and "apt-get " not in source,
            "Dockerfile installs packages from a mutable OS repository")
    require("builder-plsql-intelligence" not in source, "separate engine builder remains")

    builds = re.findall(r"^RUN cargo build.*$", source, re.MULTILINE)
    require(len(builds) == 1, f"expected one release cargo build, found {len(builds)}")
    require(" --locked " in f" {builds[0]} ", "release cargo build lacks --locked")
    require("--no-default-features" not in builds[0], "container disables default features")

    require("FROM runtime-base AS runtime\n" in source, "core runtime does not inherit runtime-base")
    require("runtime-plsql-intelligence" not in source, "separate PL/SQL runtime remains")
    require("useradd --uid 10001 --gid 10001 --no-create-home" in source, "fixed runtime UID/GID is missing")
    require("USER 10001:10001" in source, "runtime user is not fixed and nonzero")
    require("USER root" not in source and "USER 0" not in source, "runtime resets to root")
    require(
        'RUN test "$(id -u)" -eq 10001' in source,
        "runtime build does not execute as the fixed nonzero UID",
    )
    require(
        "/home/oraclemcp/.config/oraclemcp" in source
        and "/home/oraclemcp/.local/state/oraclemcp" in source,
        "bounded config/state writable paths are missing",
    )


ALLOWED = {
    "!Cargo.toml",
    "!Cargo.lock",
    "!rust-toolchain.toml",
    "!LICENSE-CDLA-Permissive-2.0",
    "!.cargo/",
    "!.cargo/config.toml",
    "!scripts/",
    "!scripts/cargo_build_guard.sh",
    "!scripts/check_build_lease.sh",
    "!crates/",
    "!crates/*/",
    "!crates/*/Cargo.toml",
    "!crates/oraclemcp/build.rs",
    "!crates/*/README.md",
    "!crates/*/src/",
    "!crates/*/src/**",
    "!crates/oraclemcp-db/benches/",
    "!crates/oraclemcp-db/benches/classify_type.rs",
    "!crates/oraclemcp-db/benches/lob_capping.rs",
    "!crates/oraclemcp-db/benches/page_serialization.rs",
    "!crates/oraclemcp/install.sh",
    "!crates/oraclemcp/install.ps1",
    "!crates/oraclemcp/demo/seed.sql",
    "!crates/oraclemcp/selftest/readonly_cases.json",
    "!crates/oraclemcp-core/ci_taxonomy.json",
    "!web/",
    "!web/dist/",
    "!web/dist/**",
}
BARRIERS = {
    ".cargo/**",
    "scripts/**",
    "crates/**",
    "crates/*/**",
    "crates/*/src/**",
    "crates/oraclemcp-db/benches/**",
    "web/**",
    "web/dist/**",
}
SENSITIVE = {
    "**/.env",
    "**/.env.*",
    "**/.aws/**",
    "**/.oci/**",
    "**/.azure/**",
    "**/.kube/**",
    "**/.docker/config.json",
    "**/.ssh/**",
    "**/.gnupg/**",
    "**/.npmrc",
    "**/.pypirc",
    "**/.netrc",
    "**/.git/**",
    "**/.beads/**",
    "**/.claude/**",
    "**/.codex/**",
    "**/.agents/**",
    "**/.ntm/**",
    "**/.cursor/**",
    "**/.continue/**",
    "**/.gemini/**",
    "**/.aider*",
    "**/todelete/**",
    "**/wallet/**",
    "**/Wallet_*/**",
    "**/node_modules/**",
    "**/playwright-report/**",
    "**/test-results/**",
    "**/tests/artifacts/**",
    "**/target/**",
    "**/tnsnames.ora",
    "**/sqlnet.ora",
    "**/oraaccess.xml",
    "**/id_rsa",
    "**/id_ed25519",
    "**/credentials.json",
    "**/*-credentials.json",
    "**/secrets.json",
    "**/*-secrets.json",
    "**/*.key",
    "**/*.pem",
    "**/*.p12",
    "**/*.pfx",
    "**/*.sso",
    "**/*.jks",
    "**/*.keystore",
    "**/*.dmp",
    "**/*.db",
    "**/*.sqlite",
    "**/*.sqlite3",
    "**/*.log",
    "**/*.tfstate",
    "**/*.tfstate.*",
    "**/*.kdbx",
    "**/*.ovpn",
}


def validate_dockerignore(source: str) -> None:
    patterns = [
        line.strip()
        for line in source.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    require(patterns and patterns[0] == "**", "Docker context is not deny-all by default")
    allowed = {pattern for pattern in patterns if pattern.startswith("!")}
    require(allowed == ALLOWED, f"Docker context allowlist drifted: {sorted(allowed ^ ALLOWED)}")
    missing_barriers = BARRIERS.difference(patterns)
    require(
        not missing_barriers,
        f"Docker context parent re-ignore barriers missing: {sorted(missing_barriers)}",
    )
    missing_sensitive = SENSITIVE.difference(patterns)
    require(not missing_sensitive, f"sensitive context exclusions missing: {sorted(missing_sensitive)}")


def rejects(label: str, validator, mutated: str) -> None:
    try:
        validator(mutated)
    except AssertionError:
        return
    raise AssertionError(f"negative fixture unexpectedly passed: {label}")


def validate_operations(source: str) -> None:
    match = re.search(
        r"# Against a configured profile\.(?P<block>.*?)\nfi\n```",
        source,
        re.DOTALL,
    )
    require(match is not None, "documented profile bind command is missing")
    block = match.group("block")
    root_guard = 'if [ "$(id -u)" -eq 0 ]; then'
    else_branch = "\nelse\n"
    docker_command = 'docker run -i --rm --user "$(id -u):$(id -g)"'
    require(root_guard in block, "documented profile bind does not refuse root")
    require(else_branch in block, "documented root refusal does not guard the Docker branch")
    require(docker_command in block, "documented profile bind lacks the nonroot UID override")
    require(
        block.index(root_guard) < block.index(else_branch) < block.index(docker_command),
        "documented Docker command is reachable from the root branch",
    )
    require(
        '$container_state:/home/oraclemcp/.local/state/oraclemcp' in block,
        "documented bind mounts do not preserve private host ownership",
    )


# Unit contract for the checker shared by native archive and image execution.
# Real artifact execution remains a separate acceptance step.
spec = importlib.util.spec_from_file_location(
    "release_artifact_acceptance", root / "scripts/release_artifact_acceptance.py")
acceptance = importlib.util.module_from_spec(spec)
spec.loader.exec_module(acceptance)
required_tools = {
    "oracle_plsql_parse", "oracle_plsql_analyze", "oracle_plsql_what_breaks",
    "oracle_plsql_lineage", "oracle_lineage", "oracle_plsql_sast",
    "oracle_plsql_doc", "oracle_plsql_live_snapshot", "oracle_plsql_blast_radius",
}
require(acceptance.EXPECTED_TOOLS == required_tools, "nine-tool acceptance contract drifted")
for surface in ("--json info", "tools/list"):
    acceptance.verify_tool_surface(required_tools | {"oracle_query"}, True, surface)
    acceptance.verify_tool_surface({"oracle_query"}, False, surface)
    for tool in required_tools:
        for names, engine in ((required_tools - {tool}, True), ({tool}, False)):
            try:
                acceptance.verify_tool_surface(names, engine, surface)
            except RuntimeError:
                pass
            else:
                raise AssertionError(f"{surface} accepted incorrect engine={engine} tool {tool}")

# The Windows sampler returns bytes; ps returns KiB. Unrelated processes on
# the shared runner must never contribute to a target's measurement.
metrics_spec = importlib.util.spec_from_file_location(
    "release_build_metrics", root / "scripts/release_build_metrics.py")
metrics = importlib.util.module_from_spec(metrics_spec)
metrics_spec.loader.exec_module(metrics)
for platform, multiplier in (("nt", 1), ("posix", 1024)):
    with patch.object(metrics.os, "name", platform), patch.object(
        metrics.subprocess, "check_output", return_value="10 1 7\n11 10 5\n12 11 3\n13 1 30000\n"
    ):
        require(metrics.process_tree_rss(10) == 15 * multiplier, "release build RSS tree or units changed")

validate_ci(ci)
validate_release(release)
validate_docker_recovery(docker_recovery)
validate_python_lock(python_lock)
validate_dockerfile(dockerfile)
validate_dockerignore(dockerignore)
validate_operations(operations)
require(
    "/home/oraclemcp/.config/oraclemcp:ro" in operations
    and "/root/.config/oraclemcp:ro" not in operations,
    "container configuration mount documentation does not match the nonroot HOME",
)
# The nonroot bind contract is enforced against docs/operations.md (the
# `operations` require above); the concise README links to it rather than
# duplicating the full secure-bind block. README is not a proof surface.
require(
    "runAsUser: 10001" in operations
    and "runAsGroup: 10001" in operations
    and "fsGroup: 10001" in operations
    and "/home/nonroot/" not in operations,
    "Kubernetes runtime identity does not match the image",
)

rejects("PSScriptAnalyzer version drift", validate_ci, ci.replace('"1.25.0"', '"1.25.1"', 1))
rejects("advisory PL/SQL lane", validate_ci, ci.replace("  plsql-intelligence:\n", "  plsql-intelligence:\n    continue-on-error: true\n", 1))
rejects("engine-free artifact check expects the engine", validate_ci,
        ci.replace("--target engine-free-linux --expect-engine false",
                   "--target engine-free-linux --expect-engine true", 1))
rejects("release artifact check opts out of the engine", validate_release,
        release.replace('release_artifact_acceptance.py --binary "$binary"',
                        'release_artifact_acceptance.py --binary "$binary" --expect-engine false', 1))
rejects("rehearsal image is built but never executed", validate_release,
        release.replace('release_artifact_acceptance.py --image "$image" --target linux-amd64-rehearsal',
                        'echo "image built"', 1))
rejects("manual tag dispatch could publish crates", validate_release,
        release.replace("    if: ${{ github.event_name == 'push' && startsWith",
                        "    if: ${{ startsWith", 1))
rejects("missing native archive acceptance target", validate_release,
        release.replace("            runner: macos-15\n            archive: tar.gz", "            runner: macos-15\n            archive: tar.gz", 1)
        .replace("          - target: aarch64-apple-darwin\n            runner: macos-15\n            archive: tar.gz\n", "", 1))
rejects(
    "PSScriptAnalyzer unpinned install",
    validate_ci,
    ci.replace(" -RequiredVersion $env:PSSCRIPTANALYZER_VERSION", "", 1),
)
rejects("python-oracledb version drift", validate_ci, ci.replace('"4.0.2"', '"4.0.3"', 1))
w4_start = ci.index("  oracle-free23-w4:\n")
rejects(
    "python-oracledb W4 fixture bypasses wheelhouse",
    validate_ci,
    ci[:w4_start] + ci[w4_start:].replace("--no-index", "", 1),
)
rejects("mutated Python wheel hash", validate_python_lock,
        python_lock.replace("579f2c568433523a990cde5bea73c980d144754dc54d3ab2cd37efd670dc31d6", "0" * 64, 1))
rejects("tag-only service", validate_ci, ci.replace(ORACLE_SERVICE, "gvenzl/oracle-free:23-slim", 1))
rejects(
    "tag-only Dockerfile frontend",
    validate_dockerfile,
    dockerfile.replace(DOCKERFILE_FRONTEND, "# syntax=docker/dockerfile:1", 1),
)
rejects("tag-only Docker builder", validate_dockerfile, dockerfile.replace(BUILDER_IMAGE, "rust:1.88.0-slim-bookworm", 1))
rejects("tag-only Docker runtime", validate_dockerfile, dockerfile.replace(RUNTIME_IMAGE, "debian:bookworm-slim", 1))
rejects(
    "wrong builder OS digest",
    validate_dockerfile,
    dockerfile.replace("38bc5a86d998772d4aec2348656ed21438d20fcdce2795b56ca434cf21430d89", "0" * 64, 1),
)
rejects("unlocked Cargo build", validate_dockerfile, dockerfile.replace("cargo build --locked", "cargo build", 1))
rejects("root runtime", validate_dockerfile, dockerfile.replace("USER 10001:10001", "USER root", 1))
rejects("Docker context default allow", validate_dockerignore, dockerignore.replace("**\n", "", 1))
rejects(
    "Docker context parent barrier removed",
    validate_dockerignore,
    dockerignore.replace("crates/*/**\n", "", 1),
)
rejects("unexpected context inclusion", validate_dockerignore, dockerignore + "\n!secrets/**\n")
rejects("private-key exclusion removed", validate_dockerignore, dockerignore.replace("**/*.key\n", "", 1))
rejects(
    "root guard detached from Docker branch",
    validate_operations,
    operations.replace("\nelse\n", "\nfi\n", 1),
)

print("container-supply-chain-contract-test: static contracts OK")
PY

[ "$MODE" = "--context" ] || exit 0
command -v docker >/dev/null 2>&1 || fail "docker is required for --context"
docker buildx version >/dev/null 2>&1 || fail "docker buildx is required for --context"
command -v tar >/dev/null 2>&1 || fail "tar is required for --context"

documented_bind_block="$(python3 - "$ROOT/docs/operations.md" <<'PY'
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
start = source.index("# Against a configured profile.")
end = source.index("\n```", start)
print(source[start:end])
PY
)"
root_guard_output="$(
  DOCUMENTED_BIND_BLOCK="$documented_bind_block" sh -c '
    id() {
      case "$1" in
        -u | -g) printf "%s\\n" 0 ;;
        *) command id "$@" ;;
      esac
    }
    docker() { printf "%s\\n" docker-called; }
    eval "$DOCUMENTED_BIND_BLOCK"
  '
)"
if grep -F "docker-called" <<<"$root_guard_output" >/dev/null; then
  fail "documented root refusal still reaches docker run"
fi

dockerfile_check="$(docker buildx build --check --progress=plain "$ROOT" 2>&1)" || {
  printf '%s\n' "$dockerfile_check" >&2
  fail "Dockerfile frontend check failed"
}
printf '%s\n' "$dockerfile_check"
grep -F "Check complete, no warnings found." <<<"$dockerfile_check" >/dev/null ||
  fail "Dockerfile frontend check reported warnings"

actual_inventory="$(context_inventory)"
python3 - "$ROOT" "$actual_inventory" <<'PY'
from __future__ import annotations

import hashlib
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
inventory = sys.argv[2].splitlines()
files = {
    entry.removeprefix("context/")
    for entry in inventory
    if entry.startswith("context/") and not entry.endswith("/")
}
exact = {
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "LICENSE-CDLA-Permissive-2.0",
    ".cargo/config.toml",
    "scripts/cargo_build_guard.sh",
    "scripts/check_build_lease.sh",
    "crates/oraclemcp/install.sh",
    "crates/oraclemcp/install.ps1",
    "crates/oraclemcp/build.rs",
    "crates/oraclemcp/demo/seed.sql",
    "crates/oraclemcp/selftest/readonly_cases.json",
    "crates/oraclemcp-core/ci_taxonomy.json",
    "crates/oraclemcp-db/benches/classify_type.rs",
    "crates/oraclemcp-db/benches/lob_capping.rs",
    "crates/oraclemcp-db/benches/page_serialization.rs",
}


def allowed(path: str) -> bool:
    return (
        path in exact
        or re.fullmatch(r"crates/[^/]+/Cargo\.toml", path) is not None
        or re.fullmatch(r"crates/[^/]+/README\.md", path) is not None
        or re.fullmatch(r"crates/[^/]+/src/.+", path) is not None
        or path.startswith("web/dist/")
    )


unexpected = sorted(path for path in files if not allowed(path))
if unexpected:
    raise AssertionError(f"unexpected actual Docker context files: {unexpected}")

tracked = set(
    subprocess.run(
        ["git", "-C", str(root), "ls-files"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()
)
untracked = sorted(files.difference(tracked))
untracked_outside_dist = [path for path in untracked if not path.startswith("web/dist/")]
if untracked_outside_dist:
    raise AssertionError(
        f"untracked files reached actual Docker context: {untracked_outside_dist}"
    )

dist_prefix = "web/dist/"
dist_files = {path.removeprefix(dist_prefix) for path in files if path.startswith(dist_prefix)}
hash_name = "oraclemcp-dashboard.sha256"
hash_path = root / "web/dist" / hash_name
if not hash_path.is_file():
    raise AssertionError("reviewed dashboard hash inventory is missing from Docker context")
manifest: dict[str, str] = {}
for line in hash_path.read_text(encoding="utf-8").splitlines():
    match = re.fullmatch(r"([0-9a-f]{64})  \./(.+)", line)
    if match is None:
        raise AssertionError(f"invalid dashboard hash inventory line: {line!r}")
    digest, path = match.groups()
    if path.startswith("/") or ".." in pathlib.PurePosixPath(path).parts or path in manifest:
        raise AssertionError(f"unsafe or duplicate dashboard inventory path: {path!r}")
    manifest[path] = digest

expected_dist = set(manifest) | {hash_name}
if dist_files != expected_dist:
    raise AssertionError(
        "dashboard Docker context differs from its reviewed hash inventory: "
        f"{sorted(dist_files ^ expected_dist)}"
    )

for path, expected_digest in manifest.items():
    actual_digest = hashlib.sha256((root / "web/dist" / path).read_bytes()).hexdigest()
    if actual_digest != expected_digest:
        raise AssertionError(f"dashboard Docker context digest mismatch: {path}")

required = {
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    "LICENSE-CDLA-Permissive-2.0",
    ".cargo/config.toml",
    "scripts/cargo_build_guard.sh",
    "scripts/check_build_lease.sh",
    "crates/oraclemcp/Cargo.toml",
    "crates/oraclemcp/src/main.rs",
    "crates/oraclemcp/install.sh",
    "crates/oraclemcp/install.ps1",
    "crates/oraclemcp-core/ci_taxonomy.json",
    "crates/oraclemcp-db/benches/classify_type.rs",
    "crates/oraclemcp-db/benches/lob_capping.rs",
    "crates/oraclemcp-db/benches/page_serialization.rs",
    "web/dist/index.html",
    "web/dist/oraclemcp-dashboard.cyclonedx.json",
    "web/dist/oraclemcp-dashboard.sha256",
}
missing = sorted(required.difference(files))
if missing:
    raise AssertionError(f"required actual Docker context files missing: {missing}")

print(f"container-supply-chain-contract-test: actual reviewed inventory OK ({len(files)} files)")
PY

context_root="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/oraclemcp-container-context.XXXXXX")"
python3 - "$ROOT" "$context_root" <<'PY'
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
context = pathlib.Path(sys.argv[2])


def add(path: str, data: bytes = b"sentinel\n") -> None:
    target = context / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


add(".dockerignore", (root / ".dockerignore").read_bytes())
add(
    "Dockerfile",
    b"# syntax=docker/dockerfile:1@sha256:87999aa3d42bdc6bea60565083ee17e86d1f3339802f543c0d03998580f9cb89\n"
    b"FROM scratch\nCOPY . /context\n",
)

required = [
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/config.toml",
    "scripts/cargo_build_guard.sh",
    "scripts/check_build_lease.sh",
    "crates/oraclemcp/Cargo.toml",
    "crates/oraclemcp/src/main.rs",
    "crates/oraclemcp/install.sh",
    "crates/oraclemcp/install.ps1",
    "crates/oraclemcp-core/ci_taxonomy.json",
    "crates/oraclemcp-db/benches/classify_type.rs",
    "crates/oraclemcp-db/benches/lob_capping.rs",
    "crates/oraclemcp-db/benches/page_serialization.rs",
    "web/dist/index.html",
]
for path in required:
    add(path, b"required-build-input\n")

excluded = [
    ".env",
    ".env.production",
    ".aws/credentials",
    ".oci/config",
    ".azure/accessTokens.json",
    ".kube/config",
    ".docker/config.json",
    ".ssh/id_rsa",
    ".npmrc",
    ".netrc",
    ".beads/beads.db",
    ".claude/session.json",
    ".codex/history.jsonl",
    ".agents/state.json",
    ".ntm/pane.log",
    "todelete/quarantine.txt",
    "wallet/cwallet.sso",
    "network/tnsnames.ora",
    "certs/client.key",
    "secrets/token.pem",
    "target/debug/oraclemcp",
    "tests/artifacts/live-customer.json",
    "web/node_modules/pkg/index.js",
    "web/playwright-report/index.html",
    "crates/oraclemcp/src/.env",
    "crates/oraclemcp/src/client.key",
    "crates/oraclemcp/src/cloud-credentials.json",
    "crates/oraclemcp/src/local.tfstate",
    "web/dist/wallet/cwallet.sso",
    "web/dist/private.pem",
    "crates/oraclemcp-audit/fuzz/artifacts/crash-deadbeef",
    "crates/oraclemcp/benches/local.rs",
    "crates/oraclemcp/demo/unrelated.sql",
    "crates/oraclemcp/selftest/unrelated.json",
    "crates/oraclemcp-db/benches/local.rs",
    "crates/oraclemcp/tests/local.rs",
    "scripts/foreign-helper.sh",
    "web/src/app/local.tsx",
]
for path in excluded:
    add(path)
PY

inventory="$(
  docker buildx build --progress=plain --output=type=tar,dest=- "$context_root" |
    tar -tf -
)"

for path in \
  Cargo.toml \
  Cargo.lock \
  rust-toolchain.toml \
  .cargo/config.toml \
  scripts/cargo_build_guard.sh \
  scripts/check_build_lease.sh \
  crates/oraclemcp/Cargo.toml \
  crates/oraclemcp/src/main.rs \
  crates/oraclemcp/install.sh \
  crates/oraclemcp/install.ps1 \
  crates/oraclemcp-core/ci_taxonomy.json \
  crates/oraclemcp-db/benches/classify_type.rs \
  crates/oraclemcp-db/benches/lob_capping.rs \
  crates/oraclemcp-db/benches/page_serialization.rs \
  web/dist/index.html; do
  grep -Fx "context/$path" <<<"$inventory" >/dev/null ||
    fail "required build input was excluded from Docker context: $path"
done

for path in \
  .env \
  .env.production \
  .aws/credentials \
  .oci/config \
  .azure/accessTokens.json \
  .kube/config \
  .docker/config.json \
  .ssh/id_rsa \
  .npmrc \
  .netrc \
  .beads/beads.db \
  .claude/session.json \
  .codex/history.jsonl \
  .agents/state.json \
  .ntm/pane.log \
  todelete/quarantine.txt \
  wallet/cwallet.sso \
  network/tnsnames.ora \
  certs/client.key \
  secrets/token.pem \
  target/debug/oraclemcp \
  tests/artifacts/live-customer.json \
  web/node_modules/pkg/index.js \
  web/playwright-report/index.html \
  crates/oraclemcp/src/.env \
  crates/oraclemcp/src/client.key \
  crates/oraclemcp/src/cloud-credentials.json \
  crates/oraclemcp/src/local.tfstate \
  web/dist/wallet/cwallet.sso \
  web/dist/private.pem \
  crates/oraclemcp-audit/fuzz/artifacts/crash-deadbeef \
  crates/oraclemcp/benches/local.rs \
  crates/oraclemcp/demo/unrelated.sql \
  crates/oraclemcp/selftest/unrelated.json \
  crates/oraclemcp-db/benches/local.rs \
  crates/oraclemcp/tests/local.rs \
  scripts/foreign-helper.sh \
  web/src/app/local.tsx; do
  if grep -Fx "context/$path" <<<"$inventory" >/dev/null; then
    fail "excluded sentinel reached Docker context: $path"
  fi
done

host_config="$context_root/host-config"
host_state="$context_root/host-state"
mkdir -p "$host_config" "$host_state"
chmod 0700 "$host_config" "$host_state"
printf '%s\n' '[profiles.fixture]' >"$host_config/profiles.toml"
chmod 0600 "$host_config/profiles.toml"
test "$(id -u)" -ne 0 || fail "host-UID bind proof refuses root"
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -e HOME=/home/oraclemcp \
  -e XDG_CONFIG_HOME=/home/oraclemcp/.config \
  -e XDG_STATE_HOME=/home/oraclemcp/.local/state \
  -v "$host_config:/home/oraclemcp/.config/oraclemcp:ro" \
  -v "$host_state:/home/oraclemcp/.local/state/oraclemcp" \
  debian:bookworm-slim@sha256:3783cc01769c7b2b1b83a5c5ad96c815348e28ed7da68e2e3687004faa906251 \
  sh -ceu '
    test "$(id -u)" -ne 0
    test -r "$XDG_CONFIG_HOME/oraclemcp/profiles.toml"
    test -w "$XDG_STATE_HOME/oraclemcp"
    printf "%s\n" verified >"$XDG_STATE_HOME/oraclemcp/bind-proof"
  '
test "$(cat "$host_state/bind-proof")" = "verified" ||
  fail "host-UID state bind did not persist the container write"

echo "container-supply-chain-contract-test: BuildKit sentinel and nonroot bind inventories OK ($context_root)"
