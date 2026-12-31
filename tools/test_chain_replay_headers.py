#!/usr/bin/env python3
"""Check bounded replay-header preflight against an independent Python oracle."""
import argparse
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from build_native_modules import bundle

MAX = 2**64 - 1


def oracle(base_height, base_time, headers, trailing):
    # Framing and ordering only. This deliberately does not check signatures,
    # work, state roots, ancestry, or the stricter opt-in timestamp policy.
    size = 216 * len(headers) + trailing
    if size < 216 or size > 216 * 64 or size % 216:
        return False
    height, timestamp = base_height, base_time
    for next_height, next_time in headers:
        if next_height != height + 1 or next_height > MAX or next_time <= timestamp:
            return False
        height, timestamp = next_height, next_time
    return True


def cases():
    yield 0, 0, [], 0
    yield 0, 0, [(1, 1)], 0
    yield 0, 0, [(1, MAX)], 0
    yield MAX - 1, MAX - 1, [(MAX, MAX)], 0
    yield MAX, 0, [(0, 1)], 0
    yield 0, MAX, [(1, MAX)], 0
    yield 0, 0, [(1, 1), (3, 2)], 0
    yield 0, 0, [(1, 1), (2, 1)], 0
    yield 0, 0, [(1, 1)], 1
    yield 0, 0, [(i, i) for i in range(1, 65)], 0
    yield 0, 0, [(i, i) for i in range(1, 66)], 0
    rng = random.Random(0xC4A132)
    for _ in range(64):
        base_h = rng.randrange(0, 2**63)
        base_t = rng.randrange(0, 2**63)
        h, t = base_h, base_t
        headers = []
        for _ in range(rng.randrange(1, 7)):
            h += 1
            t += rng.randrange(1, 1000)
            headers.append((h, t))
        mode = rng.randrange(4)
        if mode < 2:
            j = rng.randrange(len(headers))
            h, t = headers[j]
            headers[j] = (h + 1, t) if mode == 0 else (h, base_t)
        yield base_h, base_t, headers, (1 if mode == 3 else 0)


def generate():
    tests = []
    for number, (base_h, base_t, headers, trailing) in enumerate(cases(), 1):
        # Pack headers independently in network order, then emit their values.
        raw = b"".join(struct.pack(">QQ", h, t) for h, t in headers)
        lines = ["    { let mut headers: Vec<u8> = Vec::new();"]
        for h, t in struct.iter_unpack(">QQ", raw):
            lines.append(f"      put64(&mut headers, {h}u64); put64(&mut headers, {t}u64);")
        expected = str(oracle(base_h, base_t, headers, trailing)).lower()
        lines.append(f"      if !check({base_h}u64, {base_t}u64, &headers, {trailing}, {expected}) {{ return {number}; }} }}")
        tests.append("\n".join(lines))
    return """
fn put64(out: &mut Vec<u8>, value: u64) {
    let mut i: usize = 0;
    while i < 8 { out.push(((value >> ((7 - i) * 8)) & 255) as u8); i = i + 1; }
}
fn check(h: u64, t: u64, headers: &Vec<u8>, trailing: usize, expected: bool) -> bool {
    let mut records: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < headers.len() {
        let mut j: usize = 0;
        while j < 16 { records.push(headers[i + j]); j = j + 1; }
        while j < 216 { records.push(0u8); j = j + 1; }
        i = i + 16;
    }
    i = 0;
    while i < trailing { records.push(0u8); i = i + 1; }
    native_chain::chain_replay_headers_valid(&records, h, t) == expected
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
            raise SystemExit(f"Replay header oracle case failed: {result.returncode}")
    print("Replay header oracle checks passed")


if __name__ == "__main__":
    main()
