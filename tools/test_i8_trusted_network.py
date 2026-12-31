#!/usr/bin/env python3
"""Verify caller-trusted model digests against Python hashlib and matrix oracles."""
import argparse
import hashlib
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from i8_checked_network_oracle import encode_blob, oracle
from i8_packed_network_oracle import encode_features
from test_native_modules import words


def generate():
    rng = random.Random(51)
    rows = ((2, -1, 3, 0, 1), (-3, 2, 0, 1, -2), (1, -2, -1, 3, 3),
            (3, 3, -2, -1, 0), (2, -1, 1, -2, 2), (-2, 3, -1, 1, -3),
            (1, 1, -2, 2, 1))
    original = encode_blob(rows)
    modified = encode_blob(rows[:4] + (rows[6], rows[4], rows[5]))
    corrupt = original[:-1] + bytes([original[-1] ^ 1])
    features = encode_features((1, -2, 3, 0))
    digest = hashlib.sha256(original).digest()
    vectors = [(original, digest, oracle(features, original)),
               (modified, hashlib.sha256(modified).digest(), oracle(features, modified)),
               # A new, correctly checksummed model must still fail the old trust anchor.
               (modified, digest, 255),
               # A trusted digest does not bypass the model's structural checks.
               (corrupt, hashlib.sha256(corrupt).digest(), 255),
               (b"", hashlib.sha256(b"").digest(), 255),
               (original[:-1], hashlib.sha256(original[:-1]).digest(), 255),
               (original + bytes([0]), hashlib.sha256(original + bytes([0])).digest(), 255)]
    for _ in range(32):
        model = encode_blob([tuple(rng.randrange(-128, 128) for _ in range(5)) for _ in range(7)])
        vectors.append((model, hashlib.sha256(model).digest(), oracle(features, model)))
    for bit in range(40 * 8):
        changed = bytearray(original)
        changed[bit // 8] ^= 1 << (bit % 8)
        vectors.append((bytes(changed), digest, 255))
    for bit in range(32 * 8):
        changed = bytearray(digest)
        changed[bit // 8] ^= 1 << (bit % 8)
        vectors.append((original, bytes(changed), 255))
    checks = [f'if !check("{blob.hex()}", {features}u64, {words(trusted)}, {expected}) {{ return false; }}'
              for blob, trusted, expected in vectors]
    for invalid_features in (128, 1 << 32):
        checks.append(f'if !check("{original.hex()}", {invalid_features}u64, {words(digest)}, 255) {{ return false; }}')
    return """
fn nibble(b: u8) -> u8 {
    if b >= 97u8 { b - 87u8 } else { b - 48u8 }
}
fn check(hex: &str, features: u64, trusted: [u32; 8], expected: i64) -> bool {
    let chars = hex.as_bytes();
    let mut blob: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < chars.len() {
        blob.push(nibble(chars[i]) * 16u8 + nibble(chars[i+1]));
        i = i + 2;
    }
    native_inference::infer_i8_trusted_network4(features, &blob, &trusted) == expected
}
fn check_all() -> bool {
""" + "\n".join(checks) + """
    true
}
fn main() -> i32 { if check_all() { 0 } else { 1 } }
""", len(vectors) + 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    args = parser.parse_args()
    source, count = generate()
    with tempfile.TemporaryDirectory(prefix="mantle-trusted-model-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source)
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print(f"Trusted I8 model: {count} independent SHA-256 and matrix oracle cases passed")


if __name__ == "__main__":
    main()
