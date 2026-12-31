#!/usr/bin/env python3
"""Compile the pinned JSMN C scanner and its Sigil adaptation and compare traces."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = "b08b9001b5fce1eb5269fdf3bcfd9b532265192d"
PINS = {
    "reproducibles_lab/experiments/jsmn-native-differential/jsmn/jsmn.h":
        "94a0ca818c47a9c223462f655e10e74646adf3cee13c4b14aaf7c047373be5f6",
    "reproducibles_lab/experiments/jsmn-native-differential/jsmn/LICENSE":
        "0e15025bf5662d29b694dcbac9e9303805ecf85db56858533a64caab4b0ae6e6",
    "mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed":
        "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299",
}
SEED = "mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
CHECKS = 4 * 256 * 6 * 3


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compare(actual, expected):
    if len(expected.splitlines()) != CHECKS:
        raise ValueError("incomplete C oracle")
    if actual != expected:
        a, b = actual.splitlines(), expected.splitlines()
        for i, (left, right) in enumerate(zip(a, b)):
            if left != right:
                raise ValueError(f"row {i}: Sigil {left!r}, C {right!r}")
        raise ValueError("trace length or final newline differs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mantle", required=True, type=Path)
    parser.add_argument("--work", required=True, type=Path)
    parser.add_argument("--receipt", required=True, type=Path)
    args = parser.parse_args()
    root = args.mantle.resolve()
    for name, expected in PINS.items():
        if digest((root / name).read_bytes()) != expected:
            raise ValueError(f"pin mismatch: {name}")
    with tempfile.TemporaryDirectory(prefix=".build-", dir=args.work) as tmp:
        tmp = Path(tmp)
        subprocess.run(["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-I", str(root),
                        str(HERE / "oracle.c"), "-o", str(tmp / "oracle")],
                       check=True, timeout=120)
        subprocess.run([sys.executable, str(root / "tools/anvil_compile.py"),
                        str(HERE / "scan.sigil"), "-o", str(tmp / "native"),
                        "--compiler", str(root / SEED)],
                       check=True, timeout=120, stdout=subprocess.DEVNULL)
        expected = subprocess.check_output([str(tmp / "oracle")], timeout=120)
        actual = subprocess.check_output([str(tmp / "native")], timeout=120)
        compare(actual, expected)
        for corrupt in (b"changed\n" + actual, actual[:-1]):
            try:
                compare(corrupt, expected)
            except ValueError:
                continue
            raise ValueError("corrupt trace accepted")
    result = {
        "status": "pass", "base": BASE, "checks": CHECKS,
        "negative_controls_rejected": 2, "pins": PINS,
        "sigil_sha256": digest((HERE / "scan.sigil").read_bytes()),
        "oracle_sha256": digest((HERE / "oracle.c").read_bytes()),
        "trace_sha256": digest(actual),
    }
    args.receipt.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
