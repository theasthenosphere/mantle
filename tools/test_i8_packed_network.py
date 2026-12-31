#!/usr/bin/env python3
"""Check tagged packed model execution against independent integer matrices."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from i8_packed_network_oracle import encode_features, encode_model, oracle

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "ubeloer_primitives/native_inference/inference.ub"


def native_unit():
    source = NATIVE.read_text()
    dot_start = source.index("pub fn infer_i8_dot4(")
    dot_end = source.index("// Reference CPU inference operations", dot_start)
    model_start = source.index("// Parameterized 4-4-3 signed-byte model.")
    model_end = source.index("// End parameterized packed network.", model_start)
    return ("mod native_inference {\n" + source[dot_start:dot_end] +
            source[model_start:model_end] + "\n}\n")


def cases():
    rng = random.Random(48)
    fixed = [(2, -1, 3, 0, 1), (-3, 2, 0, 1, -2), (1, -2, -1, 3, 3),
             (3, 3, -2, -1, 0), (2, -1, 1, -2, 2), (-2, 3, -1, 1, -3),
             (1, 1, -2, 2, 1)]
    words = encode_model(fixed)
    result = [(encode_features(x), words) for x in
              ((0, 0, 0, 0), (15, 15, -15, -15), (-15, 15, 0, 15),
               (-15, 0, 15, -15), (-16, 0, 0, 0), (0, 0, 0, 16))]
    for _ in range(256):
        rows = [tuple(rng.randrange(-128, 128) for _ in range(5)) for _ in range(7)]
        x = tuple(rng.randrange(-15, 16) for _ in range(4))
        result.append((encode_features(x), encode_model(rows)))
    for rows in ([(-128,)*5]*7, [(127,)*5]*7, [(0,)*5]*7):
        result.extend((encode_features(x), encode_model(rows)) for x in
                      ((15,)*4, (-15,)*4, (0,)*4))
    result.append((1 << 32, words))
    for i in range(5):
        bad = list(words)
        bad[i] ^= 1 << 56
        result.append((0, tuple(bad)))
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", required=True, type=Path)
    args = p.parse_args()
    checks = []
    vectors = cases()
    for x, words in vectors:
        call = ", ".join(f"{v}u64" for v in (x, *words))
        checks.append(f"if native_inference::infer_i8_packed_network4({call}) != {oracle(x, words)} {{ return false; }}")
    source = native_unit() + "fn check() -> bool {\n" + "\n".join(checks) + "\ntrue }\n"
    source += "fn main() -> i32 { if check() { 0 } else { 1 } }\n"
    with tempfile.TemporaryDirectory(prefix="mantle-packed-network-") as tmp:
        root = Path(tmp)
        unit, binary = root / "unit.ub", root / "probe"
        unit.write_text(source)
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print(f"Packed I8 network: {len(vectors)} independent oracle cases passed")


if __name__ == "__main__":
    main()
