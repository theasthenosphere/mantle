#!/usr/bin/env python3
"""Compare replay registry-binding preflight to an independent wire oracle."""
import argparse
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from build_native_modules import bundle

MAX = 2**64 - 1


def registry_bytes(size):
    return bytes((i * 29 + 7) & 255 for i in range(size))


def wire_record(sender, recipient, key_index, flip):
    key = bytearray(registry_bytes(32 * (key_index + 1))[-32:])
    if flip < 32:
        key[flip] ^= 1
    return bytes(88) + struct.pack(">QQ", sender, recipient) + bytes(16) + key + bytes(64)


def oracle(count, registry, records):
    if count > 65536 or len(registry) != count * 32:
        return False
    if not 216 <= len(records) <= 216 * 64 or len(records) % 216:
        return False
    for offset in range(0, len(records), 216):
        sender, recipient = struct.unpack_from(">QQ", records, offset + 88)
        if sender >= count or recipient >= count:
            return False
        if records[offset + 120:offset + 152] != registry[sender * 32:(sender + 1) * 32]:
            return False
    return True


def cases():
    # Each record is (sender, recipient, key index, flipped key byte).
    yield 0, 0, [], 0
    yield 1, 32, [(0, 0, 0, 32)], 0
    yield 2, 64, [(0, 1, 0, 32), (1, 0, 1, 32)], 0
    yield 2, 64, [(0, 1, 0, 32), (1, 0, 0, 32)], 0
    yield 2, 64, [(0, 1, 0, 32), (1, 0, 1, 31)], 0
    yield 2, 63, [(0, 1, 0, 32)], 0
    yield 2, 65, [(0, 1, 0, 32)], 0
    yield 2, 64, [(MAX, 0, 0, 32)], 0
    yield 2, 64, [(0, MAX, 0, 32)], 0
    yield 65537, 0, [(0, 0, 0, 32)], 0
    yield 2, 64, [(0, 1, 0, 32)], 1
    yield 2, 64, [(0, 1, 0, 32)] * 64, 0
    yield 2, 64, [(0, 1, 0, 32)] * 65, 0
    rng = random.Random(3301)
    for _ in range(48):
        count = rng.randrange(1, 7)
        rows = []
        for _ in range(rng.randrange(1, 5)):
            sender, recipient = rng.randrange(count), rng.randrange(count)
            rows.append((sender, recipient, sender, 32))
        if rng.randrange(2):
            j = rng.randrange(len(rows))
            a, b, k, _ = rows[j]
            rows[j] = (a, b, k, rng.randrange(32))
        yield count, count * 32, rows, 0


def generate():
    checks = []
    for number, (count, size, rows, trailing) in enumerate(cases(), 1):
        registry = registry_bytes(size)
        wire = b"".join(wire_record(*row) for row in rows) + bytes(trailing)
        expected = str(oracle(count, registry, wire)).lower()
        lines = [f"    {{ let mut registry: Vec<u8> = Vec::new();",
                 f"      fill_registry(&mut registry, {size});",
                 "      let mut wire: Vec<u8> = Vec::new();"]
        for sender, recipient, key, flip in rows:
            lines.append(f"      record(&mut wire, {sender}u64, {recipient}u64, {key}, {flip});")
        if trailing:
            lines.append(f"      let mut extra: usize = 0; while extra < {trailing} {{ wire.push(0u8); extra = extra + 1; }}")
        lines.append(f"      if native_chain::chain_replay_registry_bindings_valid(&wire, &registry, {count}) != {expected} {{ return {number}; }} }}")
        checks.append("\n".join(lines))
    return """
fn put64(out: &mut Vec<u8>, value: u64) {
    let mut i: usize = 0;
    while i < 8 { out.push(((value >> ((7 - i) * 8)) & 255) as u8); i = i + 1; }
}
fn fill_registry(out: &mut Vec<u8>, size: usize) {
    let mut i: usize = 0;
    while i < size { out.push(((i * 29 + 7) & 255) as u8); i = i + 1; }
}
fn record(out: &mut Vec<u8>, sender: u64, recipient: u64, key: usize, flip: usize) {
    let mut i: usize = 0;
    while i < 88 { out.push(0u8); i = i + 1; }
    put64(out, sender); put64(out, recipient);
    i = 0; while i < 16 { out.push(0u8); i = i + 1; }
    i = 0;
    while i < 32 {
        let mut byte = ((key * 32 + i) * 29 + 7) & 255;
        if i == flip { byte = byte ^ 1; }
        out.push(byte as u8); i = i + 1;
    }
    i = 0; while i < 64 { out.push(0u8); i = i + 1; }
}
fn main() -> i32 {
""" + "\n".join(checks) + "\n    0\n}\n"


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
            raise SystemExit(f"Replay registry oracle case failed: {result.returncode}")
    print("Replay registry binding oracle checks passed")


if __name__ == "__main__":
    main()
