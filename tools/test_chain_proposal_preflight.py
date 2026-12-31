#!/usr/bin/env python3
"""Compare proposal structural preflight with an independent wire decoder."""
import argparse
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from build_native_modules import bundle

MAX = (1 << 64) - 1


def oracle(raw, registry, count, height, time):
    if count > 65536 or len(registry) != count * 32:
        return False
    if not raw or len(raw) % 144 or len(raw) > 144 * 64:
        return False
    if height + len(raw) // 144 > MAX:
        return False
    for offset in range(0, len(raw), 144):
        stamp, _, sender, recipient, nonce, amount = struct.unpack_from(">6Q", raw, offset)
        if (stamp <= time or sender >= count or recipient >= count or sender == recipient
                or nonce == MAX or amount == 0):
            return False
        if raw[offset + 48:offset + 80] != registry[sender * 32:(sender + 1) * 32]:
            return False
        time = stamp
    return True


def cases():
    # The signature and work nonce are deliberately arbitrary in this preflight.
    rng = random.Random(3501)

    def make(rows, count, height, time, size=None, flip=None, tail=0):
        size = count * 32 if size is None else size
        registry = bytes((i * 29 + 7) & 255 for i in range(size))
        raw = b"".join(struct.pack(">6Q", *r) +
                       bytes(((r[2] * 32 + i) * 29 + 7) & 255 for i in range(32)) +
                       bytes(64) for r in rows) + bytes(tail)
        if flip is not None:
            raw = raw[:flip] + bytes([raw[flip] ^ 1]) + raw[flip + 1:]
        return raw, registry, count, height, time

    row = (101, 0, 0, 1, 0, 1)
    yield make([], 2, 0, 100)
    yield make([row], 2, 0, 100)
    yield make([row], 2, MAX, 100)
    yield make([row], 2, MAX - 1, 100)
    yield make([row], 2, 0, 101)
    yield make([row], 2, 0, 100, size=63)
    yield make([row], 2, 0, 100, flip=79)
    yield make([row], 2, 0, 100, tail=1)
    yield make([(101, 0, MAX, 1, 0, 1)], 2, 0, 100)
    yield make([(101, 0, 0, MAX, 0, 1)], 2, 0, 100)
    yield make([(101, 0, 0, 0, 0, 1)], 2, 0, 100)
    yield make([(101, 0, 0, 1, MAX, 1)], 2, 0, 100)
    yield make([(101, 0, 0, 1, 0, 0)], 2, 0, 100)
    yield make([(i + 101, 0, 0, 1, i, 1) for i in range(64)], 2, 0, 100)
    yield make([(i + 101, 0, 0, 1, i, 1) for i in range(65)], 2, 0, 100)
    yield make([row], 65537, 0, 100, size=0)
    for _ in range(40):
        count = rng.randrange(2, 8)
        rows = [(101 + i, rng.getrandbits(64), 0, rng.randrange(1, count),
                 i, rng.randrange(1, 1000)) for i in range(rng.randrange(1, 5))]
        mode = rng.randrange(4)
        yield make(rows, count, rng.randrange(MAX - 100), 100,
                   flip=(48 + rng.randrange(32)) if mode == 1 else None,
                   tail=int(mode == 2), size=count * 32 + int(mode == 3))


def generate():
    checks = []
    for number, (raw, registry, count, h, t) in enumerate(cases(), 1):
        lines = [f"    {{ let mut r: Vec<u8> = Vec::new(); let mut keys: Vec<u8> = Vec::new();",
                 f"      fill(&mut keys, {len(registry)});"]
        # Reconstruct exact wire bytes independently of the native parser.
        # Signature bytes are irrelevant to this structural check.
        for offset in range(0, len(raw) - len(raw) % 144, 144):
            fields = struct.unpack_from(">6Q", raw, offset)
            lines.append("      put_record(&mut r, " + ", ".join(f"{v}u64" for v in fields) + ");")
            key = raw[offset + 48:offset + 80]
            sender = fields[2]
            for j, b in enumerate(key):
                if b != ((sender * 32 + j) * 29 + 7) & 255:
                    lines.append(f"      r[{offset + 48 + j}] = {b}u8;")
        if len(raw) % 144:
            lines.append(f"      let mut j: usize = 0; while j < {len(raw) % 144} {{ r.push(0u8); j = j + 1; }}")
        expected = str(oracle(raw, registry, count, h, t)).lower()
        lines.append(f"      if native_chain::chain_proposal_batch_headers_valid(&r, &keys, {count}, {h}u64, {t}u64) != {expected} {{ return {number}; }} }}")
        checks.append("\n".join(lines))
    return """
fn put64(out: &mut Vec<u8>, value: u64) {
    let mut i: usize = 0;
    while i < 8 { out.push(((value >> ((7 - i) * 8)) & 255) as u8); i = i + 1; }
}
fn fill(out: &mut Vec<u8>, count: usize) {
    let mut i: usize = 0;
    while i < count { out.push(((i * 29 + 7) & 255) as u8); i = i + 1; }
}
fn put_record(out: &mut Vec<u8>, t: u64, work: u64, s: u64, r: u64, n: u64, amount: u64) {
    put64(out, t); put64(out, work); put64(out, s); put64(out, r);
    put64(out, n); put64(out, amount);
    let mut i: usize = 0;
    while i < 32 { out.push((((s & 255) * 32 + i as u64) * 29 + 7) as u8); i = i + 1; }
    i = 0;
    while i < 64 { out.push(0u8); i = i + 1; }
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
            raise SystemExit(f"Proposal preflight case failed: {result.returncode}")
    print("Proposal preflight wire oracle checks passed")


if __name__ == "__main__":
    main()
