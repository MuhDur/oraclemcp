#!/usr/bin/env python3
"""Verify the stock driver's TLS trace and a wrong trust anchor on this run's ADB."""

import io
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from oci_adb_wallet_forms import probe
from driver import DriverError


PEM = serialization.Encoding.PEM


def vector(stream, width):
    size = stream.read(width)
    if len(size) != width:
        raise ValueError("incomplete TLS vector length")
    length = int.from_bytes(size, "big")
    value = stream.read(length)
    if len(value) != length:
        raise ValueError("incomplete TLS vector")
    return value


def client_hello_sni(encoded):
    """Read RFC 6066 extension 0 from the serialized handshake rustls sends."""
    data = io.BytesIO(encoded)
    if data.read(1) != b"\x01":
        raise ValueError("expected ClientHello")
    hello = io.BytesIO(vector(data, 3))
    if data.read() or len(hello.read(34)) != 34:
        raise ValueError("invalid ClientHello length")
    for width in (1, 2, 1):  # session ID, cipher suites and compression methods
        vector(hello, width)
    extensions = io.BytesIO(vector(hello, 2))
    if hello.read():
        raise ValueError("invalid ClientHello extensions")
    sent = False
    while kind := extensions.read(2):
        body = io.BytesIO(vector(extensions, 2))
        if kind == b"\x00\x00":
            names = io.BytesIO(vector(body, 2))
            if sent or body.read() or names.read(1) != b"\x00" or not vector(names, 2) or names.read():
                raise ValueError("invalid DNS server name extension")
            sent = True
    return sent


class Handshake:
    def __init__(self):
        self.hellos = []
        self.chains = set()
        self.established = False
        self.connect_failed = False

    def observe(self, line):
        if line.startswith("oraclemcp_driver_cx::connect:") and " step=tls established " in line:
            self.established = True
        try:
            event = json.loads(line)
        except ValueError:
            return
        if not isinstance(event, dict):
            return
        result = event.get("result")
        if isinstance(result, dict):
            connection = result.get("structuredContent")
            if isinstance(connection, dict) and connection.get("connected") is False:
                error = connection.get("connection_error")
                if isinstance(error, dict) and error.get("error_class") == "CONNECTION_FAILED":
                    self.connect_failed = True
        if not str(event.get("target", "")).startswith("rustls::client::"):
            return
        msg = event.get("fields", {}).get("message", "")
        if not isinstance(msg, str):
            return
        if msg.startswith("Sending ClientHello "):
            wire = re.search(r"\bencoded:\s*([0-9a-fA-F]+),", msg)
            try:
                self.hellos.append(client_hello_sni(bytes.fromhex(wire[1])) if wire else None)
            except ValueError:
                self.hellos.append(None)
        if msg.startswith("Server cert is "):
            ders = re.findall(r"CertificateDer\(0x([a-fA-F0-9]+)\)", msg)
            if ders:
                self.chains.add(tuple(bytes.fromhex(der) for der in ders))

    def sni(self):
        return self.hellos[0] if self.hellos and len(set(self.hellos)) == 1 else None


def verify_peer(work, trace, wallet_cas):
    if len(trace.chains) != 1:
        return None, None, False
    chain = [x509.load_der_x509_certificate(der).public_bytes(PEM) for der in next(iter(trace.chains))]
    leaf = work / "peer.pem"
    leaf.write_bytes(chain[0])
    verify = ["openssl", "verify", "-purpose", "sslserver"]
    if len(chain) > 1:
        intermediates = work / "peer-intermediates.pem"
        intermediates.write_bytes(b"".join(chain[1:]))
        verify += ["-untrusted", str(intermediates)]
    # Verify the actual peer independently against each trust source. Use the same
    # stock system roots as the clean child process and exclude all defaults for the wallet.
    clean = {"PATH": os.environ["PATH"]}
    def verify_with(options):
        return subprocess.run([*verify, *options, str(leaf)], env=clean, capture_output=True, text=True)
    platform = verify_with([]).returncode == 0
    roots = work / "wallet-cas.pem"
    roots.write_bytes(b"".join(c.public_bytes(PEM) for c in wallet_cas))
    anchored = verify_with(["-trusted", str(roots), "-partial_chain"])
    # X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN / UNABLE_TO_GET_ISSUER_CERT_LOCALLY.
    unknown_issuer = anchored.returncode != 0 and bool(re.search(r"error (19|20) at \d+ depth", anchored.stderr))
    return platform, anchored.returncode == 0, unknown_issuer


def wrong_ca(work, key, leaf, wallet_cas, password):
    # Keep the run's mTLS identity. Replace both trust inputs with one unrelated
    # CA so a platform-anchored ADB cannot turn the negative into a success.
    ca = work / "wrong-ca.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-subj", "/CN=Unrelated Test CA", "-keyout", os.devnull, "-out", str(ca)],
                   capture_output=True, check=True)
    wallet = work / "wallet"
    wallet.mkdir()
    # Keep the actual client issuer chain for mTLS. Omit the wallet's other
    # trusted server CAs. Verify below that this reduced wallet rejects the peer.
    client_chain = [leaf]
    while client_chain[-1].subject != client_chain[-1].issuer:
        issuers = [c for c in wallet_cas if c.subject == client_chain[-1].issuer and c not in client_chain]
        if len(issuers) != 1:
            break
        client_chain[-1].verify_directly_issued_by(issuers[0])
        client_chain.append(issuers[0])
    (wallet / "ewallet.pem").write_bytes(
        key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.BestAvailableEncryption(password))
        + b"".join(c.public_bytes(PEM) for c in client_chain) + ca.read_bytes())
    empty = work / "empty-roots"
    empty.mkdir()
    return wallet, {"SSL_CERT_FILE": str(ca), "SSL_CERT_DIR": str(empty)}, [
        *client_chain, x509.load_pem_x509_certificate(ca.read_bytes())]


def measure(binary, work, descriptor, schema, wallet, use_sni, env=None):
    trace = Handshake()
    options = {"RUST_LOG": "rustls::client=trace", "ORACLEDB_TRACE_CONNECT": "1", **(env or {})}
    try:
        probe(binary, work, descriptor, schema, wallet, True, use_sni=use_sni,
              observe=trace.observe, extra_env=options)
    except (ValueError, DriverError, TimeoutError, BrokenPipeError):
        return trace, False
    return trace, True


def conflicting_descriptor(descriptor, profile_sni):
    # The driver reads the first DESCRIPTION-level USE_SNI. Preserve the
    # downloaded wallet's addresses, service and DN, including quoted values.
    prefix = re.match(r"\(\s*DESCRIPTION\s*=\s*", descriptor, re.I)
    if not prefix:
        raise ValueError("the ADB comparison needs one wallet DESCRIPTION")
    offset = prefix.end()
    value = "OFF" if profile_sni else "ON"
    return descriptor[:offset] + f"(USE_SNI={value})" + descriptor[offset:]


def main(binary, descriptor_file, stock, schema, version):
    ident = os.environ["ADB_WALLET_PASSWORD"].encode()
    key, leaf, wallet_cas = pkcs12.load_key_and_certificates((stock / "ewallet.p12").read_bytes(), ident)
    descriptor = descriptor_file.read_text().strip()
    if key is None or leaf is None or not descriptor.startswith("("):
        raise ValueError("invalid test identity or descriptor")
    passed = True
    def record(case, trace, kind, ok, **details):
        nonlocal passed
        passed &= ok
        print(json.dumps({"case_id": case, "version": version, "chain_kind": kind,
                          "sni_sent": trace.sni(), "tls_established": trace.established,
                          "verdict": "pass" if ok else "fail", "gating": True, **details}), flush=True)

    with tempfile.TemporaryDirectory(dir=descriptor_file.parent) as temp:
        work = Path(temp)
        default, control, negative, system_only, wallet_only = (
            work / name for name in ("default", "explicit", "negative", "system-only", "wallet-only"))
        for directory in (default, control, negative, system_only, wallet_only):
            directory.mkdir()
        trace, query_ok = measure(binary, default, descriptor, schema, stock, None)
        platform, wallet_trusts, _ = verify_peer(default, trace, wallet_cas)
        kind = "public_ca" if platform else "adb_ca" if wallet_trusts else None
        stock_ok = query_ok and trace.established and kind is not None
        # A private ADB may use the same CA on both sides. A client testing a
        # missing private server root must stop before presenting its identity.
        wallet, env, reduced_cas = wrong_ca(negative, key, leaf, wallet_cas if platform else [], ident)
        # Version-specific ADB wallets can also contain public roots. Switch one
        # trust source at a time, keeping client identity, endpoint and SNI fixed.
        system_trace, system_ok = measure(binary, system_only, descriptor, schema, wallet, None)
        wallet_trace, wallet_ok = measure(binary, wallet_only, descriptor, schema, stock, None, env)
        separated = True
        for individual, ok, trusted in ((system_trace, system_ok, platform), (wallet_trace, wallet_ok, wallet_trusts)):
            separated &= (individual.chains == trace.chains and individual.sni() == trace.sni()
                          and trusted is not None and ok == trusted and individual.established == trusted
                          and (ok or individual.connect_failed))
        record("w9_b6_trust_union_real_adb", trace, kind, stock_ok and separated,
               system_only_query=system_ok, wallet_only_query=wallet_ok)
        record("w9_sni_default_real_adb", trace, kind, stock_ok and trace.sni() is True)

        # A separate diagnostic control, never a substitute for the omitted option.
        trace, query_ok = measure(binary, control, conflicting_descriptor(descriptor, True), schema, stock, True)
        platform, wallet_trusts, _ = verify_peer(control, trace, wallet_cas)
        kind = "public_ca" if platform else "adb_ca" if wallet_trusts else None
        record("w9_sni_explicit_real_adb", trace, kind,
               query_ok and trace.established and kind is not None and trace.sni() is True)
        control_chains = trace.chains
        trace, query_ok = measure(binary, negative, descriptor, schema, wallet, True, env)
        same_peer = bool(control_chains) and trace.chains == control_chains
        _, _, issuer_rejected = verify_peer(negative, trace, reduced_cas)
        record("w9_wrong_ca_real_adb", trace, kind if same_peer else None,
               not query_ok and not trace.established and trace.connect_failed and issuer_rejected
               and same_peer and trace.sni() is True)
        opt_out = work / "opt-out"
        opt_out.mkdir()
        trace, query_ok = measure(binary, opt_out, conflicting_descriptor(descriptor, False), schema, stock, False)
        record("w9_sni_opt_out_real_adb", trace, kind if trace.chains == control_chains else None,
               trace.sni() is False and query_ok and trace.established and trace.chains == control_chains)
    return 0 if passed else 1


def selftest():
    body = '(ADDRESS=(PROTOCOL=TCPS)(HOST=localhost))(SECURITY=(SSL_SERVER_CERT_DN="CN=(USE_SNI=ON)"))'
    for profile_sni, wanted in ((True, "OFF"), (False, "ON")):
        descriptor = f"(description = {body})"
        if conflicting_descriptor(descriptor, profile_sni) != f"(description = (USE_SNI={wanted}){body})":
            raise ValueError("the ADB comparison lost its conflicting descriptor setting")
    # Generate genuine ClientHello bytes without opening a network connection.
    for hostname in (None, "sni.example.test"):
        output = ssl.MemoryBIO()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        client = ctx.wrap_bio(ssl.MemoryBIO(), output, server_hostname=hostname)
        try:
            client.do_handshake()
        except ssl.SSLWantReadError:
            pass
        hello = output.read()[5:]  # TLSPlaintext header
        for data, expected in ((hello, bool(hostname)), (hello[:-1], None)):
            trace = Handshake()
            trace.observe(json.dumps({"target": "rustls::client::hs", "fields": {
                "message": f"Sending ClientHello Message {{ encoded: {data.hex()}, }}"}}))
            if trace.sni() is not expected:
                raise ValueError("ClientHello SNI does not match the encoded extension")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4], sys.argv[5]))
