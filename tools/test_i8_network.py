#!/usr/bin/env python3
"""Compare the fixed native two-layer classifier with an independent oracle."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from i8_network_oracle import oracle

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "ubeloer_primitives/native_inference/inference.ub"


def native_unit():
    source = NATIVE.read_text()
    dot_start = source.index("pub fn infer_i8_dot4(")
    dot_end = source.index("// Reference CPU inference operations", dot_start)
    model_start = source.index("// Fixed two-layer signed-byte classifier.")
    return ("mod native_inference {\n" + source[dot_start:dot_end] +
            source[model_start:source.index("// End fixed two-layer signed-byte classifier.", model_start)] + "\n}\n")


def cases():
    rng = random.Random(47)
    return ([(a, b, c, d) for a in (-15, 0, 15) for b in (-15, 0, 15)
             for c in (-15, 0, 15) for d in (-15, 0, 15)] +
            [tuple(rng.randrange(-15, 16) for _ in range(4)) for _ in range(256)] +
            [(-15, 0, 15, -15), (-16, 0, 0, 0), (0, 16, 0, 0), (0, 0, -16, 0), (0, 0, 0, 16)])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    checks = []
    for values in cases():
        call = ", ".join(map(str, values))
        checks.append(f"if native_inference::infer_i8_network4({call}) != {oracle(values)} {{ return false; }}")
    source = native_unit() + "fn check() -> bool {\n" + "\n".join(checks) + "\ntrue }\n"
    source += "fn main() -> i32 { if check() { 0 } else { 1 } }\n"
    with tempfile.TemporaryDirectory(prefix="mantle-i8-network-") as tmp:
        root = Path(tmp)
        unit, binary = root / "unit.ub", root / "probe"
        unit.write_text(source)
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print(f"I8 network: {len(cases())} independent integer oracle cases passed")


if __name__ == "__main__":
    main()
