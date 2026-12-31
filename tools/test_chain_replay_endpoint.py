#!/usr/bin/env python3
"""Differential checks for the bounded, unauthenticated replay endpoint preflight."""
import argparse
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from build_native_modules import bundle

MAX = (1 << 64) - 1


def oracle(raw, height, timestamp, final_height, final_timestamp):
    # Decode wire bytes independently. Other record fields are intentionally
    # ignored, as this is only a structural preflight.
    if not raw or len(raw) % 216 or len(raw) > 216 * 64:
        return False
    for offset in range(0, len(raw), 216):
        h, t = struct.unpack_from(">QQ", raw, offset)
        if h != height + 1 or t <= timestamp:
            return False
        height, timestamp = h, t
    return (height, timestamp) == (final_height, final_timestamp)


def wire(headers, extra=0):
    return b"".join(struct.pack(">QQ", h, t) + bytes(200) for h, t in headers) + bytes(extra)


def cases():
    yield wire([]), 0, 0, 0, 0
    yield wire([(1, 1)]), 0, 0, 1, 1
    yield wire([(1, 1)], 1), 0, 0, 1, 1
    yield wire([(MAX, MAX)]), MAX - 1, MAX - 1, MAX, MAX
    yield wire([(0, 1)]), MAX, 0, 0, 1
    yield wire([(1, 1)]), 0, 0, 1, 2
    yield wire([(1, 1)]), 0, 0, 2, 1
    yield wire([(i, i) for i in range(1, 65)]), 0, 0, 64, 64
    yield wire([(i, i) for i in range(1, 66)]), 0, 0, 65, 65
    rng = random.Random(3401)
    for _ in range(48):
        h, t = rng.randrange(MAX - 1000), rng.randrange(MAX - 1000)
        bh, bt = h, t
        headers = []
        for _ in range(rng.randrange(1, 6)):
            h += 1
            t += rng.randrange(1, 100)
            headers.append((h, t))
        mode = rng.randrange(6)
        if mode == 1:
            j = rng.randrange(len(headers))
            a, b = headers[j]
            headers[j] = (a + 1, b)
        elif mode == 2:
            j = rng.randrange(len(headers))
            a, _ = headers[j]
            headers[j] = (a, bt)
        yield wire(headers, int(mode == 3)), bh, bt, h + int(mode == 4), t + int(mode == 5)


def generate():
    tests = []
    for number, (raw, h, t, end_h, end_t) in enumerate(cases(), 1):
        # Emit only header words and padding, avoiding a huge literal source.
        lines = ["    { let mut data: Vec<u8> = Vec::new();"]
        for offset in range(0, len(raw) - len(raw) % 216, 216):
            a, b = struct.unpack_from(">QQ", raw, offset)
            lines.append(f"      record(&mut data, {a}u64, {b}u64);")
        if len(raw) % 216:
            lines.append(f"      let mut extra: usize = 0; while extra < {len(raw) % 216} {{ data.push(0u8); extra = extra + 1; }}")
        expected = str(oracle(raw, h, t, end_h, end_t)).lower()
        lines.append(f"      if native_chain::chain_replay_endpoint_valid(&data, {h}u64, {t}u64, {end_h}u64, {end_t}u64) != {expected} {{ return {number}; }} }}")
        tests.append("\n".join(lines))
    return """
fn put64(data: &mut Vec<u8>, value: u64) {
    let mut i: usize = 0;
    while i < 8 { data.push(((value >> ((7 - i) * 8)) & 255) as u8); i = i + 1; }
}
fn record(data: &mut Vec<u8>, h: u64, t: u64) {
    put64(data, h); put64(data, t);
    let mut i: usize = 0;
    while i < 200 { data.push(0u8); i = i + 1; }
}
fn main() -> i32 {
""" + "\n".join(tests) + "\n    0\n}\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        source, binary = Path(tmp) / "test.ub", Path(tmp) / "test.elf"
        source.write_text(generate())
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        result = subprocess.run([str(binary)], timeout=120)
        if result.returncode:
            raise SystemExit(f"Replay endpoint oracle case failed: {result.returncode}")
    print("Replay endpoint oracle checks passed")


if __name__ == "__main__":
    main()
