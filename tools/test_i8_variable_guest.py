#!/usr/bin/env python3
"""Compare bounded variable-shape native inference and SHA with Python."""
import argparse
import hashlib
from pathlib import Path
import random
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.i8_variable_guest_source import guest_unit, tagged_words
from tools.i8_variable_network_oracle import encode_variable, oracle
from tools.i8_packed_network_oracle import encode_features
from tools.test_native_modules import words as digest_words


def source():
    rng = random.Random(5401)
    cases = []
    for h in range(1, 4):
        for o in range(1, 4):
            for _ in range(24):
                hidden = [tuple(rng.randrange(-128, 128) for _ in range(5)) for _ in range(h)]
                output = [tuple(rng.randrange(-128, 128) for _ in range(h+1)) for _ in range(o)]
                features = encode_features(tuple(rng.randrange(-15, 16) for _ in range(4)))
                cases.append((features, encode_variable(hidden, output)))
    original = encode_variable([(1, -2, 3, 0, 1)] * 3, [(2, -1, 3, 0)] * 3)
    for bit in range(len(original)*8):
        bad = bytearray(original)
        bad[bit//8] ^= 1 << (bit % 8)
        cases.append((0, bytes(bad)))
    cases.extend(((128, original), (1 << 32, original)))
    checks = []
    for f, blob in cases:
        args = ", ".join(f"{v}u64" for v in (f, *tagged_words(blob)))
        checks.append(f"if native_inference::infer_i8_variable_network4({args}) != {oracle(f, blob)} {{ return false; }}")
    for n in range(14, 35):
        for _ in range(4):
            blob = rng.randbytes(n)
            args = ", ".join(f"{v}u64" for v in tagged_words(blob))
            digest = digest_words(hashlib.sha256(blob).digest())
            checks.append(f"{{ let digest: [u32; 8] = {digest}; "
                          f"if !native_variable_sha::verify_sha256_variable({args}, &digest) {{ return false; }} "
                          "let mut wrong = digest; wrong[7] = wrong[7] ^ 1u32; "
                          f"if native_variable_sha::verify_sha256_variable({args}, &wrong) {{ return false; }} }}")
    for length in (0, 1, 13, 35, 40, 255):
        checks.append("{ let digest: [u32; 8] = [0u32; 8]; "
                      f"if native_variable_sha::verify_sha256_variable(0u64, 0u64, 0u64, 0u64, {length << 56}u64, &digest) {{ return false; }} }}")
    return guest_unit().replace("fn main() -> i32 { 0 }\n", "") + "fn check() -> bool {\n" + "\n".join(checks) + "\ntrue }\nfn main() -> i32 { if check() { 0 } else { 1 } }\n", len(cases)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    a = p.parse_args()
    unit_source, n = source()
    with tempfile.TemporaryDirectory(prefix="mantle-variable-") as tmp:
        root = Path(tmp)
        unit, binary = root / "unit.ub", root / "probe"
        unit.write_text(unit_source)
        subprocess.run([str(a.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print(f"Variable inference: {n} oracle cases, 84 hashlib cases passed")


if __name__ == "__main__":
    main()
