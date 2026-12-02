#!/usr/bin/env python3
"""Verify the locked dalek library and its backend from Cargo's JSON build output."""

import json
import sys


def main():
    # Cargo reports the cfgs emitted by each dependency's own build script,
    # including for fresh artifacts. Only accept evidence for the built library.
    backends = set()
    libraries = set()
    unexpected = []
    finished = False
    for line in sys.stdin:
        message = json.loads(line)
        if message["reason"] == "build-finished":
            finished = message["success"]
        package = message.get("package_id", "")
        if not package.endswith("#curve25519-dalek@4.1.3"):
            continue
        if message["reason"] == "build-script-executed":
            selected = {
                cfg for cfg in message["cfgs"] if cfg.startswith("curve25519_dalek_backend=")
            }
            if selected != {'curve25519_dalek_backend="serial"'}:
                unexpected.append(sorted(selected))
            backends.add(package)
        elif (
            message["reason"] == "compiler-artifact"
            and "lib" in message["target"]["kind"]
            and any(path.endswith(".rlib") for path in message["filenames"])
        ):
            libraries.add(package)
    if not finished or not libraries or libraries != backends:
        sys.exit("Missing matching curve25519-dalek 4.1.3 library and build-script evidence")
    if unexpected:
        sys.exit(f"curve25519-dalek 4.1.3: expected serial backend, observed {unexpected}")
    print("curve25519-dalek 4.1.3 compiled with the serial backend")


if __name__ == "__main__":
    main()
