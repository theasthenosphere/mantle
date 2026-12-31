#!/usr/bin/env python3
"""Check bounded signed-byte projection against Python integer arithmetic."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle


def packed(row):
    return sum((v & 255) << (8*i) for i, v in enumerate(row))


def source():
    rng = random.Random(46)
    cases = [([0]*4, [0]*4, 0), ([-127, 127, -127, 127], [-128, 127, 127, -128], -32768),
             ([127]*4, [127]*4, 32767)]
    cases += [([rng.randrange(-127, 128) for _ in range(4)],
               [rng.randrange(-128, 128) for _ in range(4)], rng.randrange(-32768, 32768))
              for _ in range(256)]
    checks = []
    for x, w, bias in cases:
        expected = sum(a*b for a, b in zip(x, w)) + bias
        args = ", ".join(map(str, x))
        checks.append(f"if native_inference::infer_i8_dot4({args}, {packed(w)}u64, {bias}) != {expected} {{ return false; }}")
    for args in ("-128, 0, 0, 0, 0u64, 0", "0, 0, 0, 128, 0u64, 0",
                 "0, 0, 0, 0, 4294967296u64, 0", "0, 0, 0, 0, 0u64, -32769",
                 "0, 0, 0, 0, 0u64, 32768"):
        checks.append(f"if native_inference::infer_i8_dot4({args}) != -1000000000 {{ return false; }}")
    return "fn check() -> bool {\n" + "\n".join(checks) + "\ntrue }\n" +            "fn main() -> i32 { if check() { 0 } else { 1 } }\n"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    a = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-i8-dot4-") as td:
        root = Path(td)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(a.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("I8 dot4: independent Python integer oracle and bounds passed")


if __name__ == "__main__":
    main()
