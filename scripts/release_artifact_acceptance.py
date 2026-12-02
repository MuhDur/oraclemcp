#!/usr/bin/env python3
"""Execute a release binary or image and verify its advertised MCP tool surface."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

EXPECTED_TOOLS = {
    "oracle_plsql_parse",
    "oracle_plsql_analyze",
    "oracle_plsql_what_breaks",
    "oracle_plsql_lineage",
    "oracle_lineage",
    "oracle_plsql_sast",
    "oracle_plsql_doc",
    "oracle_plsql_live_snapshot",
    "oracle_plsql_blast_radius",
}


def run(argv: list[str], *, input_bytes: bytes | None = None, env: dict[str, str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(argv, input=input_bytes, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, check=False)


def frame(message: dict[str, object]) -> bytes:
    return json.dumps(message, separators=(",", ":")).encode() + b"\n"


def parse_frames(data: bytes) -> list[dict[str, object]]:
    messages = []
    for line in data.splitlines():
        if not line.strip():
            continue
        value = json.loads(line)
        if isinstance(value, dict):
            messages.append(value)
    return messages


def verify_tool_surface(names: set[str], expected_engine: bool, surface: str) -> None:
    expected = EXPECTED_TOOLS if expected_engine else set()
    observed = EXPECTED_TOOLS & names
    if observed != expected:
        raise RuntimeError(
            f"{surface} PL/SQL tools differ: missing={sorted(expected - observed)} "
            f"unexpected={sorted(observed - expected)}"
        )


def command_for(binary: str | None, image: str | None, mode: str, config: Path) -> list[str]:
    if image:
        container_config = "/tmp/oraclemcp-release-acceptance.toml"
        return [
            "docker", "run", "--rm", "-i",
            "--mount", f"type=bind,source={config.resolve()},target={container_config},readonly",
            "--env", f"ORACLEMCP_CONFIG={container_config}",
            "--entrypoint", "oraclemcp", image, *mode.split(),
        ]
    if not binary:
        raise RuntimeError("provide --binary or --image")
    return [str(Path(binary).resolve()), *mode.split()]


def main() -> int:
    parser = argparse.ArgumentParser()
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--binary")
    source.add_argument("--image")
    parser.add_argument("--target", required=True)
    parser.add_argument("--expect-engine", choices=("true", "false"), default="true",
                        help="release artifacts require true; false checks the engine-free opt-out")
    args = parser.parse_args()
    expected_engine = args.expect_engine == "true"

    with tempfile.TemporaryDirectory(prefix="oraclemcp-release-acceptance-") as home:
        env = os.environ.copy()
        config = Path(home) / "profiles.toml"
        config.write_text(
            'schema_version = 2\n'
            'default_profile = "release_acceptance"\n\n'
            '[[profiles]]\n'
            'name = "release_acceptance"\n'
            'connect_string = "127.0.0.1:1/RELEASE_ACCEPTANCE"\n'
            'default_level = "READ_ONLY"\n'
            'max_level = "READ_ONLY"\n',
            encoding="utf-8",
        )
        if args.image:
            # Docker needs the caller's context. Only this synthetic file is
            # mounted into the container, whose configured user reads it.
            config.chmod(0o644)
        else:
            env.update(HOME=home, XDG_CONFIG_HOME=f"{home}/.config",
                       XDG_STATE_HOME=f"{home}/.local/state", ORACLEMCP_CONFIG=str(config))
        version = run(command_for(args.binary, args.image, "--version", config), env=env)
        if version.returncode != 0:
            raise RuntimeError(f"--version failed ({version.returncode}): {version.stderr.decode(errors='replace')}")
        info = run(command_for(args.binary, args.image, "--json info", config), env=env)
        if info.returncode != 0:
            raise RuntimeError(f"--json info failed ({info.returncode}): {info.stderr.decode(errors='replace')}")
        info_value = json.loads(info.stdout)
        if info_value.get("engine") is not expected_engine:
            raise RuntimeError(f"--json info did not report engine={args.expect_engine}: {info_value}")
        info_tools = set(info_value.get("tools", []))
        verify_tool_surface(info_tools, expected_engine, "--json info")
        doctor = run(command_for(args.binary, args.image, "--json doctor", config), env=env)
        if doctor.returncode != 0:
            raise RuntimeError(f"doctor failed ({doctor.returncode}): {doctor.stderr.decode(errors='replace')}")
        stdio = run(
            command_for(args.binary, args.image, "serve --allow-no-auth", config),
            input_bytes=b"".join(
                [
                    frame({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "release-artifact-acceptance", "version": "1"}}}),
                    frame({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
                    frame({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                ]
            ),
            env=env,
        )
        if stdio.returncode != 0:
            raise RuntimeError(f"stdio MCP server failed ({stdio.returncode}): {stdio.stderr.decode(errors='replace')}")
        replies = {message.get("id"): message for message in parse_frames(stdio.stdout)}
        tools_reply = replies.get(2)
        if not isinstance(tools_reply, dict) or "result" not in tools_reply:
            raise RuntimeError(f"tools/list did not return a result: {replies}")
        tools = tools_reply["result"].get("tools", [])  # type: ignore[union-attr]
        names = {tool.get("name") for tool in tools if isinstance(tool, dict)}
        verify_tool_surface(names, expected_engine, "tools/list")
        print(f"target={args.target}")
        print(version.stdout.decode(errors="replace").strip())
        print(
            f"engine={args.expect_engine} doctor=PASS tool_count={len(tools)} "
            f"required_tools={','.join(sorted(EXPECTED_TOOLS)) if expected_engine else 'none'}"
        )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001 - acceptance output must report subprocess diagnostics
        print(f"release-artifact-acceptance: FAIL: {error}", file=sys.stderr)
        raise SystemExit(1) from error
