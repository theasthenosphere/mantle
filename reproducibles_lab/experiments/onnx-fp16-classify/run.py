#!/usr/bin/env python3
"""Compare the Sigil port with the pinned ONNX Runtime C++ header."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

UPSTREAM = "2d924974ef147392ced8409d36bd6d2e7fcc8a74"
HEADER = "include/onnxruntime/core/session/onnxruntime_float16.h"
HEADER_SHA = "88b242845d25981633a0bbd1c148e273cf8bfb016ea3f57c4af41a06530f72b0"


def check(actual, expected):
    a, b = actual.splitlines(), expected.splitlines()
    if len(a) != 65536 or len(b) != 65536:
        raise ValueError(f"wrong row counts {len(a)}, {len(b)}")
    for i, (left, right) in enumerate(zip(a, b)):
        if left.split() != right.split():
            raise ValueError(f"binary16 {i:04x}: Sigil {left!r}, C++ {right!r}")
    return len(a) * 3


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("mantle", "work", "receipt"):
        p.add_argument("--" + name, type=Path, required=True)
    args = p.parse_args()
    upstream = Path(os.environ["MANTLE_LAB_INPUT_ONNX_SOURCE"])
    work = args.work
    here = Path(__file__).resolve().parent

    def git(*command):
        return subprocess.check_output(["git", "-C", str(upstream), *command])

    if git("rev-parse", "HEAD").decode().strip() != UPSTREAM:
        raise ValueError("upstream HEAD differs from pin")
    header = git("show", UPSTREAM + ":" + HEADER)
    if hashlib.sha256(header).hexdigest() != HEADER_SHA:
        raise ValueError("upstream header hash differs from pin")
    (work / "onnxruntime_float16.h").write_bytes(header)
    oracle = work / "oracle"
    native = work / "classify"
    subprocess.run(["c++", "-std=c++17", "-O2", "-I", str(work),
                    str(here / "oracle.cc"), "-o", str(oracle)], check=True)
    root = args.mantle
    seed = root / "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
    subprocess.run([sys.executable, str(root / "tools/anvil_compile.py"),
                    str(here / "classify.sigil"), "-o", str(native),
                    "--compiler", str(seed)], check=True, timeout=120)
    expected = subprocess.check_output([str(oracle)], text=True, timeout=120)
    actual = subprocess.check_output([str(native)], text=True, timeout=120)
    checks = check(actual, expected)
    damaged = "999 " + actual.split(" ", 1)[1]
    try:
        check(damaged, expected)
    except ValueError:
        pass
    else:
        raise ValueError("corrupt output accepted")
    args.receipt.write_text(json.dumps({
        "status": "pass", "checks": checks, "patterns": 65536,
        "output_sha256": hashlib.sha256(actual.encode()).hexdigest()
    }, indent=2) + "\n")


if __name__ == "__main__":
    main()
