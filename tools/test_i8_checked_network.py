#!/usr/bin/env python3
"""Check versioned model decoding and corruption rejection against Python."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from i8_checked_network_oracle import encode_blob, oracle, words
from i8_packed_network_oracle import encode_features
from test_i8_packed_network import native_unit as packed_unit

ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "ubeloer_primitives/native_inference/inference.ub"


def native_unit():
    source = NATIVE.read_text()
    start = source.index("// Versioned 40-byte model:")
    end = source.index("// End checked packed network.", start)
    return packed_unit().removesuffix("\n}\n") + "\n" + source[start:end] + "\n}\n"


def cases():
    rng = random.Random(49)
    rows = ((2, -1, 3, 0, 1), (-3, 2, 0, 1, -2), (1, -2, -1, 3, 3),
            (3, 3, -2, -1, 0), (2, -1, 1, -2, 2), (-2, 3, -1, 1, -3),
            (1, 1, -2, 2, 1))
    blob = encode_blob(rows)
    result = [(encode_features(x), blob) for x in
              ((0, 0, 0, 0), (15, 15, -15, -15), (-15, 15, 0, 15), (-16, 0, 0, 0))]
    for i in range(40):
        for bit in range(8):
            bad = bytearray(blob)
            bad[i] ^= 1 << bit
            result.append((0, bytes(bad)))
    for _ in range(128):
        rows = [tuple(rng.randrange(-128, 128) for _ in range(5)) for _ in range(7)]
        x = tuple(rng.randrange(-15, 16) for _ in range(4))
        result.append((encode_features(x), encode_blob(rows)))
    result.append((1 << 32, blob))
    return result


def test_guest_framing():
    from probe_mantleos_i8_checked_network_guest import observed_payload
    payload = bytes.fromhex("4800db7f04400000")
    launch = b"\n> spawn\n"
    exit_line = b"SP E=04000110 X=7FDB0048 K=1\n"
    assert observed_payload(launch + payload + exit_line, payload)
    assert observed_payload(launch + b".!" + payload + b".." + exit_line, payload)
    assert not observed_payload(payload + exit_line, payload)
    assert not observed_payload(launch + payload[:-1] + exit_line, payload)
    assert not observed_payload(launch + payload + b"extra" + exit_line, payload)
    assert not observed_payload(launch + payload + exit_line + launch + payload + exit_line, payload)


def main():
    test_guest_framing()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    args = p.parse_args()
    checks = []
    vectors = cases()
    for features, blob in vectors:
        call = ", ".join(f"{v}u64" for v in (features, *words(blob)))
        checks.append(f"if native_inference::infer_i8_checked_network4({call}) != {oracle(features, blob)} {{ return false; }}")
    source = native_unit() + "fn check() -> bool {\n" + "\n".join(checks) + "\ntrue }\n"
    source += "fn main() -> i32 { if check() { 0 } else { 1 } }\n"
    with tempfile.TemporaryDirectory(prefix="mantle-checked-network-") as tmp:
        root = Path(tmp)
        unit, binary = root / "unit.ub", root / "probe"
        unit.write_text(source)
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print(f"Checked I8 network: {len(vectors)} independent oracle cases passed")


if __name__ == "__main__":
    main()
