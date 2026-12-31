#!/usr/bin/env python3
"""Compare proposal state preflight with an independent wire/state oracle."""
import argparse
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from build_native_modules import bundle

MAX = (1 << 64) - 1


def oracle(raw, registry, balances, nonces, height, timestamp):
    if (len(balances) != len(nonces) or len(balances) > 65536 or
            len(registry) != 32 * len(balances) or not raw or
            len(raw) % 144 or len(raw) > 144 * 64 or height + len(raw) // 144 > MAX):
        return False
    b, n = list(balances), list(nonces)
    for offset in range(0, len(raw), 144):
        t, _, sender, recipient, nonce, amount = struct.unpack_from(">6Q", raw, offset)
        if (t <= timestamp or sender >= len(b) or recipient >= len(b) or
                sender == recipient or not amount or nonce == MAX):
            return False
        if raw[offset + 48:offset + 80] != registry[sender * 32:(sender + 1) * 32]:
            return False
        if n[sender] != nonce or b[sender] < amount or b[recipient] + amount > MAX:
            return False
        b[sender] -= amount
        b[recipient] += amount
        n[sender] += 1
        timestamp = t
    return True


def cases():
    rng = random.Random(3601)

    def case(b, n, rows, height=0, flip=None, tail=0):
        registry = bytes((i * 29 + 7) & 255 for i in range(len(b) * 32))
        raw = b"".join(struct.pack(">6Q", t, 0, s, r, nonce, amount) +
                       bytes(((s * 32 + i) * 29 + 7) & 255 for i in range(32)) +
                       bytes(64) for t, s, r, nonce, amount in rows) + bytes(tail)
        if flip is not None:
            raw = raw[:flip] + bytes([raw[flip] ^ 1]) + raw[flip + 1:]
        return b, n, raw, registry, height, 100

    yield case([10, 0, 0], [0, 0, 0], [(101, 0, 1, 0, 10), (102, 1, 2, 0, 10)])
    yield case([10, 0, 0], [0, 0, 0], [(101, 0, 1, 0, 10), (102, 1, 2, 0, 11)])
    yield case([10, 0], [0, 0], [(101, 0, 1, 0, 4), (102, 0, 1, 0, 1)])
    yield case([10, 0], [0, 0], [(101, 0, 1, 0, 4), (102, 0, 1, 1, 1)])
    yield case([1, MAX], [0, 0], [(101, 0, 1, 0, 1)])
    yield case([1, MAX - 1], [MAX - 1, 0], [(101, 0, 1, MAX - 1, 1)])
    yield case([2, 0], [MAX - 1, 0], [(101, 0, 1, MAX - 1, 1), (102, 0, 1, MAX, 1)])
    yield case([1, 0], [0], [(101, 0, 1, 0, 1)])
    yield case([1, 0], [0, 0], [(101, 0, 1, 0, 1)], height=MAX)
    yield case([1, 0], [0, 0], [(101, 0, 1, 0, 1)], flip=48)
    yield case([1, 0], [0, 0], [(101, 0, 1, 0, 1)], tail=1)
    yield case([1] * 64 + [0] * 64, [0] * 128,
               [(101 + i, i, i + 64, 0, 1) for i in range(64)])
    for _ in range(40):
        count = rng.randrange(2, 9)
        b = [rng.randrange(1, 100) for _ in range(count)]
        n = [rng.randrange(20) for _ in range(count)]
        staged_b, staged_n = b[:], n[:]
        rows = []
        for j in range(rng.randrange(1, 7)):
            candidates = [i for i, v in enumerate(staged_b) if v]
            s = rng.choice(candidates)
            r = rng.choice([i for i in range(count) if i != s])
            amount = rng.randrange(1, staged_b[s] + 1)
            rows.append((101 + j, s, r, staged_n[s], amount))
            staged_b[s] -= amount
            staged_b[r] += amount
            staged_n[s] += 1
        if rng.randrange(2):
            t, s, r, nonce, amount = rows[-1]
            rows[-1] = (t, s, r, nonce + 1, amount)
        yield case(b, n, rows)


def generate():
    checks = []
    for number, (b, n, raw, registry, h, t) in enumerate(cases(), 1):
        lines = ["    { let mut b: Vec<u64> = Vec::new(); let mut n: Vec<u64> = Vec::new();",
                 "      let mut r: Vec<u8> = Vec::new(); let mut keys: Vec<u8> = Vec::new();"]
        lines += [f"      b.push({v}u64);" for v in b]
        lines += [f"      n.push({v}u64);" for v in n]
        lines.append(f"      fill(&mut keys, {len(registry)});")
        for offset in range(0, len(raw) - len(raw) % 144, 144):
            stamp, _, s, recipient, nonce, amount = struct.unpack_from(">6Q", raw, offset)
            lines.append("      record(&mut r, " + ", ".join(f"{v}u64" for v in
                         (stamp, s, recipient, nonce, amount)) + ");")
            key = raw[offset + 48:offset + 80]
            for j, value in enumerate(key):
                if value != ((s * 32 + j) * 29 + 7) & 255:
                    lines.append(f"      r[{offset + 48 + j}] = {value}u8;")
        if len(raw) % 144:
            lines.append(f"      let mut j: usize = 0; while j < {len(raw) % 144} {{ r.push(0u8); j = j + 1; }}")
        expected = str(oracle(raw, registry, b, n, h, t)).lower()
        lines.append(f"      if native_chain::chain_proposal_batch_state_valid(&r, &keys, &b, &n, {h}u64, {t}u64) != {expected} {{ return {number}; }} }}")
        checks.append("\n".join(lines))
    return """
fn put64(out: &mut Vec<u8>, v: u64) {
    let mut i: usize = 0;
    while i < 8 { out.push(((v >> ((7 - i) * 8)) & 255) as u8); i = i + 1; }
}
fn fill(out: &mut Vec<u8>, count: usize) {
    let mut i: usize = 0;
    while i < count { out.push(((i * 29 + 7) & 255) as u8); i = i + 1; }
}
fn record(out: &mut Vec<u8>, t: u64, s: u64, r: u64, n: u64, amount: u64) {
    put64(out, t); put64(out, 0); put64(out, s); put64(out, r); put64(out, n); put64(out, amount);
    let mut i: usize = 0;
    while i < 32 { out.push((((s & 255) * 32 + i as u64) * 29 + 7) as u8); i = i + 1; }
    i = 0;
    while i < 64 { out.push(0u8); i = i + 1; }
}
fn main() -> i32 {
""" + "\n".join(checks) + "\n    0\n}\n"


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        source, binary = Path(tmp) / "test.ub", Path(tmp) / "test.elf"
        source.write_text(generate())
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        result = subprocess.run([str(binary)], timeout=120)
        if result.returncode:
            raise SystemExit(f"Proposal state oracle case failed: {result.returncode}")
    print("Proposal state wire oracle checks passed")


if __name__ == "__main__":
    main()
