#!/usr/bin/env python3
"""Check rollback-depth arithmetic against unbounded Python integers."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle

MAX = (1 << 64) - 1


def cases():
    for a in (0, 1, MAX - 1, MAX):
        for tip in (0, 1, MAX - 1, MAX):
            for depth in (0, 1, MAX - 1, MAX):
                yield a, tip, depth
    rng = random.Random(3801)
    for _ in range(64):
        a, tip = rng.getrandbits(64), rng.getrandbits(64)
        depth = abs(tip - a)
        yield a, tip, depth
        if depth:
            yield a, tip, depth - 1


def generate():
    checks = []
    for i, (ancestor, tip, limit) in enumerate(cases(), 1):
        expected = str(0 <= tip - ancestor <= limit).lower()
        checks.append(f"    if native_chain::chain_reorg_depth_allowed({ancestor}u64, "
                      f"{tip}u64, {limit}u64) != {expected} {{ return {i % 250 + 1}; }}")
    rng = random.Random(3901)
    anchors = []
    for ancestor, tip, limit in cases():
        for floor in (0, ancestor, min(MAX, ancestor + 1), rng.getrandbits(64)):
            anchors.append((ancestor, tip, floor, limit))
    for i, (ancestor, tip, floor, limit) in enumerate(anchors):
        expected = str(floor <= ancestor <= tip and tip - ancestor <= limit).lower()
        checks.append(f"    if native_chain::chain_reorg_anchor_allowed({ancestor}u64, "
                      f"{tip}u64, {floor}u64, {limit}u64) != {expected} "
                      f"{{ return {i % 250 + 1}; }}")
    return "fn main() -> i32 {\n" + "\n".join(checks) + "\n    0\n}\n"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        source, binary = Path(tmp) / "test.ub", Path(tmp) / "test.elf"
        source.write_text(generate())
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        result = subprocess.run([str(binary)], timeout=120)
        if result.returncode:
            raise SystemExit(f"Reorg depth oracle failed: {result.returncode}")
    print("Reorg depth arithmetic oracle passed")


if __name__ == "__main__":
    main()
