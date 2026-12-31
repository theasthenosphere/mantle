#!/usr/bin/env python3
"""Compile the host port and compare every value against an independent table."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SIZES = (0, 1, 2, 3, 4, 5, 1021, 1024)
HALF = (0x0000, 0x3c00, 0xbc00, 0x0000)
SEED_SHA = "8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299"


def expected():
    for case, size in enumerate(SIZES):
        for i in range(size):
            packed = ((i // 4) * 73 + case * 19) % 256
            yield f"{case} {i} {HALF[(packed >> (2 * (i % 4))) & 3]}"


def main():
    p = argparse.ArgumentParser()
    for name in ("mantle", "work", "receipt"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    seed = a.mantle / "ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed"
    if hashlib.sha256(seed.read_bytes()).hexdigest() != SEED_SHA:
        raise ValueError("seed checksum mismatch")
    with tempfile.TemporaryDirectory(dir=a.work) as tmp:
        binary = Path(tmp) / "native"
        subprocess.run([str(seed), str(HERE / "expand.sigil"), str(binary)], check=True, timeout=120)
        output = subprocess.check_output([str(binary)], timeout=120)
    lines = output.decode().splitlines()
    oracle = list(expected())
    if lines != oracle:
        raise ValueError("binary16 output differs from the independent oracle")
    receipt = dict(status="pass", checks=len(oracle), output_sha256=hashlib.sha256(output).hexdigest())
    a.receipt.write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt))


if __name__ == "__main__":
    main()
