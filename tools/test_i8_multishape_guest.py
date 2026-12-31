#!/usr/bin/env python3
"""Check compact inference and SHA-256/32 against independent Python oracles."""
import argparse
import hashlib
from pathlib import Path
import random
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.i8_checked_network_oracle import words
from tools.i8_multishape_guest_source import guest_unit
from tools.i8_multishape_oracle import encode_compact, oracle
from tools.i8_packed_network_oracle import encode_features
from tools.test_native_modules import words as digest_words


def source():
    rng = random.Random(53)
    hidden = ((2, -1, 3, 0, 1), (-3, 2, 0, 1, -2), (1, -2, -1, 3, 3))
    output = ((2, -1, 1, 2), (-2, 3, -1, -3), (1, 1, -2, 1))
    original = encode_compact(hidden, output)
    vectors = [(encode_features(x), original) for x in ((1, -2, 3, 0), (15,)*4, (-15,)*4, (0,)*4)]
    for _ in range(128):
        h = [tuple(rng.randrange(-128, 128) for _ in range(5)) for _ in range(3)]
        o = [tuple(rng.randrange(-128, 128) for _ in range(4)) for _ in range(3)]
        vectors.append((encode_features(tuple(rng.randrange(-15, 16) for _ in range(4))), encode_compact(h, o)))
    for bit in range(256):
        changed = bytearray(original)
        changed[bit//8] ^= 1 << (bit % 8)
        vectors.append((0, bytes(changed)))
    vectors += [(128, original), (1 << 32, original)]
    checks = []
    for features, blob in vectors:
        args = ", ".join(f"{int.from_bytes(blob[i:i+8], 'little')}u64" for i in range(0, 32, 8)) + ", 0u64"
        checks.append(f"if native_inference::infer_i8_compact_network4({features}u64, {args}) != {oracle(features, blob)} {{ return false; }}")
    for _ in range(68):
        msg = rng.randbytes(32)
        args = ", ".join(f"{int.from_bytes(msg[i:i+8], 'little')}u64" for i in range(0, 32, 8)) + ", 0u64"
        expected = digest_words(hashlib.sha256(msg).digest())
        checks.append(f"{{ let digest: [u32; 8] = {expected}; "
                      f"if !native_sha32::verify_sha256_32({args}, &digest) {{ return false; }} "
                      "let mut wrong = digest; wrong[7] = wrong[7] ^ 1u32; "
                      f"if native_sha32::verify_sha256_32({args}, &wrong) {{ return false; }} }}")
    return guest_unit().replace("fn main() -> i32 { 0 }\n", "") + "fn check() -> bool {\n" + "\n".join(checks) + """
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
""", len(vectors)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    a = p.parse_args()
    unit_source, count = source()
    with tempfile.TemporaryDirectory(prefix="mantle-multishape-") as tmp:
        root = Path(tmp)
        unit, binary = root / "unit.ub", root / "probe"
        unit.write_text(unit_source)
        subprocess.run([str(a.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print(f"Compact inference: {count} oracle cases; SHA-256/32: 68 hashlib cases passed")


if __name__ == "__main__":
    main()
