#!/usr/bin/env python3
"""Exercise the native byte-vector model loader with file artifacts."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from i8_checked_network_oracle import encode_blob, oracle
from i8_packed_network_oracle import encode_features
from test_i8_checked_network import native_unit as checked_unit

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "ubeloer_primitives/native_inference/inference.ub"


def native_unit():
    source = NATIVE.read_text()
    start = source.index("// Decode exactly one versioned model")
    end = source.index("// End byte-vector model loader.", start)
    return checked_unit().removesuffix("\n}\n") + "\n" + source[start:end] + "\n}\n"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    args = p.parse_args()
    rng = random.Random(50)
    rows = [tuple(rng.randrange(-128, 128) for _ in range(5)) for _ in range(7)]
    good = encode_blob(rows)
    # Independent files exercise exact length, changed payload and header.
    artifacts = [good, b"", good[:-1], good + bytes([0]),
                 bytes([good[0] ^ 1]) + good[1:],
                 good[:-1] + bytes([good[-1] ^ 1])]
    for _ in range(48):
        artifacts.append(encode_blob([tuple(rng.randrange(-128, 128) for _ in range(5))
                                      for _ in range(7)]))
    checks = []
    with tempfile.TemporaryDirectory(prefix="mantle-i8-blob-") as tmp:
        root = Path(tmp)
        for i, blob in enumerate(artifacts):
            path = root / f"model-{i}.bin"
            path.write_bytes(blob)
            loaded = path.read_bytes()
            features = encode_features(tuple(rng.randrange(-15, 16) for _ in range(4)))
            expected = oracle(features, loaded)
            checks.append(f'if !check("{loaded.hex()}", {features}u64, {expected}) {{ return false; }}')
        source = native_unit() + """
fn nibble(b: u8) -> u8 {
    if b >= 97u8 { b - 87u8 } else { b - 48u8 }
}
fn check(hex: &str, features: u64, expected: i64) -> bool {
    let chars = hex.as_bytes();
    let mut blob: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < chars.len() {
        blob.push(nibble(chars[i]) * 16u8 + nibble(chars[i+1]));
        i = i + 2;
    }
    native_inference::infer_i8_blob_network4(features, &blob) == expected
}
fn check_all() -> bool {
""" + "\n".join(checks) + """
    true
}
fn main() -> i32 { if check_all() { 0 } else { 1 } }
"""
        unit, binary = root / "unit.ub", root / "probe"
        unit.write_text(source)
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print(f"Byte-vector model loader: {len(artifacts)} file artifacts passed")


if __name__ == "__main__":
    main()
