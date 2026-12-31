#!/usr/bin/env python3
"""Check replay state preflight with a Python wire decoder and transfer oracle."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_proposal_state import cases as proposal_cases

MAX = (1 << 64) - 1


def oracle(raw, registry, balances, nonces, height, timestamp):
    if (len(balances) != len(nonces) or len(balances) > 65536 or
            len(registry) != len(balances) * 32 or not raw or
            len(raw) % 216 or len(raw) > 216 * 64):
        return False
    b, n = list(balances), list(nonces)
    for offset in range(0, len(raw), 216):
        h, t, _ = struct.unpack_from(">3Q", raw, offset)
        s, r, nonce, amount = struct.unpack_from(">4Q", raw, offset + 88)
        if h != height + 1 or t <= timestamp or s >= len(b) or r >= len(b) or s == r:
            return False
        if not amount or nonce == MAX or raw[offset + 120:offset + 152] != registry[s*32:(s+1)*32]:
            return False
        if n[s] != nonce or b[s] < amount or b[r] + amount > MAX:
            return False
        b[s] -= amount
        b[r] += amount
        n[s] += 1
        height, timestamp = h, t
    return True


def cases():
    # Reuse deterministic input generation, independently decode replay records.
    for b, n, raw, registry, height, timestamp in proposal_cases():
        records = bytearray()
        for offset in range(0, len(raw) - len(raw) % 144, 144):
            t, work, s, r, nonce, amount = struct.unpack_from(">6Q", raw, offset)
            h = (height + offset // 144 + 1) & MAX
            records.extend(struct.pack(">3Q", h, t, work) + bytes(64) +
                           struct.pack(">4Q", s, r, nonce, amount) +
                           raw[offset + 48:offset + 144])
        records.extend(bytes(len(raw) % 144))
        yield b, n, bytes(records), registry, height, timestamp
    good = (struct.pack(">3Q", 1, 101, 0) + bytes(64) +
            struct.pack(">4Q", 0, 1, 0, 1) + bytes(32) + bytes(64))
    registry = bytes(64)
    for offset in (0, 8, 216):
        if offset == 216:
            yield [1, 0], [0, 0], good + good, registry, 0, 100
        else:
            bad = bytearray(good)
            bad[offset:offset+8] = bytes(8)
            yield [1, 0], [0, 0], bytes(bad), registry, 0, 100


def generate():
    checks = []
    for number, (b, n, raw, registry, h, t) in enumerate(cases(), 1):
        lines = ["    { let mut b: Vec<u64> = Vec::new(); let mut n: Vec<u64> = Vec::new();",
                 "      let mut r: Vec<u8> = Vec::new(); let mut keys: Vec<u8> = Vec::new();"]
        lines += [f"      b.push({v}u64);" for v in b]
        lines += [f"      n.push({v}u64);" for v in n]
        lines.append(f"      fill(&mut keys, {len(registry)});")
        for offset in range(0, len(raw) - len(raw) % 216, 216):
            height, stamp, work = struct.unpack_from(">3Q", raw, offset)
            s, r, nonce, amount = struct.unpack_from(">4Q", raw, offset + 88)
            values = (height, stamp, work, s, r, nonce, amount)
            lines.append("      record(&mut r, " + ", ".join(f"{v}u64" for v in values) + ");")
            for j, value in enumerate(raw[offset + 120:offset + 152]):
                if value != ((s * 32 + j) * 29 + 7) & 255:
                    lines.append(f"      r[{offset + 120 + j}] = {value}u8;")
        if len(raw) % 216:
            lines.append(f"      let mut j: usize = 0; while j < {len(raw) % 216} {{ r.push(0u8); j = j + 1; }}")
        expected = str(oracle(raw, registry, b, n, h, t)).lower()
        lines.append(f"      if native_chain::chain_replay_state_valid(&r, &keys, &b, &n, {h}u64, {t}u64) != {expected} {{ return {number}; }} }}")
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
fn record(out: &mut Vec<u8>, h: u64, t: u64, work: u64, s: u64, r: u64, n: u64, amount: u64) {
    put64(out, h); put64(out, t); put64(out, work);
    let mut i: usize = 0;
    while i < 64 { out.push(0u8); i = i + 1; }
    put64(out, s); put64(out, r); put64(out, n); put64(out, amount);
    i = 0;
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
            raise SystemExit(f"Replay state oracle case failed: {result.returncode}")
    print("Replay state wire oracle checks passed")


if __name__ == "__main__":
    main()
