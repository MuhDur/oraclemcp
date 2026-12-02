#!/usr/bin/env python3
"""Exercise one isolated wallet form with the external stdio MCP client."""

import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

sys.path.insert(0, str(Path(__file__).resolve().parent / "w4"))
from driver import StdioClient, initialize, tool_payload


def wallet_form(form, stock, work, password):
    """Return the sole selectable identity and whether it requires a password."""
    if form in ("stock", "descriptor"):
        return stock, True
    directory = work / "identity"
    directory.mkdir()
    if form == "sso":
        shutil.copyfile(stock / "cwallet.sso", directory / "cwallet.sso")
        return directory, False

    key, leaf, chain = pkcs12.load_key_and_certificates(
        (stock / "ewallet.p12").read_bytes(), password
    )
    if key is None or leaf is None:
        raise ValueError("stock wallet has no client identity")
    certs = b"".join(cert.public_bytes(serialization.Encoding.PEM) for cert in (leaf, *chain))
    encryption = (serialization.BestAvailableEncryption(password) if form == "encrypted_pem"
                  else serialization.NoEncryption())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption) + certs
    if form in ("pem_without_sso", "encrypted_pem"):
        (directory / "ewallet.pem").write_bytes(pem)
        return directory, form == "encrypted_pem"
    standalone = form == "standalone_p12"
    path = directory / ("client.p12" if standalone else "ewallet.p12")
    pbe = "PBE-SHA1-3DES" if form == "p12_3des_without_sso" else "AES-256-CBC"
    subprocess.run(["openssl", "pkcs12", "-export", "-out", str(path),
                    "-keypbe", pbe, "-certpbe", pbe, "-passout", "env:ADB_WALLET_PASSWORD"],
                   input=pem, check=True,
                   env={"PATH": os.environ["PATH"], "ADB_WALLET_PASSWORD": os.environ["ADB_WALLET_PASSWORD"]})
    return (path if standalone else directory), True


def probe(binary, work, descriptor, schema, wallet, requires_password, blackhole=False,
          *, use_sni=True, observe=None, extra_env=None):
    profile = "wallet_probe"
    config = work / "profiles.toml"
    timeout = 3 if blackhole else 60
    config.write_text(
        f'schema_version = 2\n[audit]\npath = {json.dumps(str(work / "audit.jsonl"))}\n'
        f'[[profiles]]\nname = "{profile}"\nusername = {json.dumps(schema)}\n'
        f'connect_string = {json.dumps(descriptor)}\ncredential_ref = "env:RUN_SCHEMA_PASSWORD"\n'
        f'default_level = "READ_ONLY"\nmax_level = "READ_ONLY"\nconnect_timeout_seconds = {timeout}\n'
        + (f'[profiles.oci]\nwallet_location = {json.dumps(str(wallet))}\n'
           'ssl_server_dn_match = true\n' if wallet else "")
        + (f'use_sni = {str(use_sni).lower()}\n' if wallet and use_sni is not None else "")
        + ('wallet_password_ref = "env:ADB_WALLET_PASSWORD"\n' if requires_password else ""),
        encoding="utf-8",
    )
    env = {k: os.environ[k] for k in ("PATH", "RUN_SCHEMA_PASSWORD")}
    if requires_password:
        env["ADB_WALLET_PASSWORD"] = os.environ["ADB_WALLET_PASSWORD"]
    env.update(ORACLEMCP_CONFIG=str(config), ORACLEMCP_TOOLS_DIR=str(work / "tools.d"),
               ORACLEMCP_AUDIT_KEY=secrets.token_hex(32), XDG_STATE_HOME=str(work / "state"))
    if blackhole:
        # Initialize MCP on an independent profile. Time one connect request,
        # excluding broker startup and its independent readiness connection.
        with config.open("a", encoding="utf-8") as file:
            file.write('\n[[profiles]]\nname = "bootstrap"\nusername = "PROBE"\n'
                       'connect_string = "127.0.0.1:1/TEST"\ncredential_ref = "env:RUN_SCHEMA_PASSWORD"\n')
    if extra_env:
        env.update(extra_env)
    client = StdioClient(binary, "bootstrap" if blackhole else profile, env, observe=observe)
    try:
        initialize(client)
        def call(name, arguments):
            payload = tool_payload(client.rpc("tools/call", {"name": name, "arguments": arguments}))
            if payload.get("isError"):
                raise ValueError(f"{name} returned a tool error")
            return payload["structuredContent"]

        if blackhole:
            call("oracle_connection_info", {})
            started = time.monotonic()
            payload = tool_payload(client.rpc("tools/call", {
                "name": "oracle_switch_profile", "arguments": {"profile": profile}
            }))
            elapsed = time.monotonic() - started
            category = payload.get("structuredContent", {}).get("error_class")
            if (payload.get("isError") is not True or category != "TIMEOUT"
                    or not timeout <= elapsed <= timeout + 1):
                raise ValueError(f"expected TIMEOUT after 3s, received {category} after {elapsed:.3f}s")
            print(f"typed TIMEOUT after {elapsed:.3f}s")
            return
        conn = call("oracle_connection_info", {})
        if conn.get("connected") is not True or conn.get("active_profile") != profile:
            raise ValueError("connection_info did not confirm the requested profile")
        rows = call("oracle_query", {"sql": "SELECT 1 AS WALLET_CHECK FROM DUAL"})["rows"]
        if len(rows) != 1 or str(rows[0].get("WALLET_CHECK")) != "1":
            raise ValueError("governed SELECT returned an unexpected result")
    finally:
        client.close()
        if observe:
            for reader in client.readers:
                reader.join(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("form", choices=("sso", "pem_without_sso", "p12_3des_without_sso",
                                        "p12_aes", "encrypted_pem", "standalone_p12", "descriptor", "stock", "blackhole"))
    parser.add_argument("binary", type=Path)
    parser.add_argument("descriptor_file", type=Path)
    parser.add_argument("stock", type=Path)
    parser.add_argument("schema")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=args.descriptor_file.parent) as temp:
        work = Path(temp)
        if args.form == "blackhole":
            descriptor = ("(DESCRIPTION=(RETRY_COUNT=2)(RETRY_DELAY=4)"
                          "(ADDRESS=(PROTOCOL=TCP)(HOST=192.0.2.1)(PORT=1521))"
                          "(CONNECT_DATA=(SERVICE_NAME=TEST)))")
            probe(args.binary, work, descriptor, "PROBE", None, False, blackhole=True)
            return
        descriptor = args.descriptor_file.read_text(encoding="utf-8").strip()
        if not descriptor.startswith("("):
            raise ValueError("the wallet test requires a full listener descriptor")
        wallet, protected = wallet_form(args.form, args.stock, work, os.environ["ADB_WALLET_PASSWORD"].encode())
        probe(args.binary, work, descriptor, args.schema, wallet, protected)


if __name__ == "__main__":
    main()
