#!/usr/bin/env python3
"""Check authenticated snapshot-range verification against independent fixtures."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import KEYS, block_hash, record, root


def snapshot(height, timestamp, head, balances, nonces, registry):
    checkpoint = (b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", 77, height, timestamp) + head
                  + struct.pack(">Q", len(balances))
                  + b"".join(struct.pack(">QQ", b, n) for b, n in zip(balances, nonces)))
    return b"UBEL-SNAP-v1\0" + struct.pack(">Q", len(checkpoint)) + checkpoint + registry


def digest(data):
    return hashlib.sha256(data).digest()


def generate():
    parent = bytes(range(32))
    registry = b"".join(KEYS)
    start = snapshot(0, 100, parent, [100, 0, 0], [0, 0, 0], registry)
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, parent, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    h2 = block_hash(2, 102, 456, h1, r2)
    end = snapshot(2, 102, h2, [75, 15, 10], [1, 1, 0], registry)
    records = (record(1, 101, 123, parent, r1, 0, 1, 0, 25)
               + record(2, 102, 456, h1, r2, 1, 2, 0, 10))
    altered = []
    # Change height, timestamp, head, balance, nonce, and an unused key.
    for pos in (42, 50, 58, 98, 106, len(end)-1):
        copy = bytearray(end)
        copy[pos] ^= 1
        altered.append(digest(copy))
    checks = "\n".join(
        f"let changed_{i}: [u32; 8] = {words(d)};\n"
        f"if native_chain::chain_verify_snapshot_range_ed25519(&start, &start_hash, "
        f"&changed_{i}, 77, &target, &records) {{ return {i+4}; }}"
        for i, d in enumerate(altered))
    return f"""
fn main() -> i32 {{
    {vec("start", [str(v)+"u8" for v in start], "u8")}
    {vec("records", [str(v)+"u8" for v in records], "u8")}
    let start_hash: [u32; 8] = {words(digest(start))};
    let end_hash: [u32; 8] = {words(digest(end))};
    let wrong: [u32; 8] = [0u32; 8];
    let target: [u32; 8] = [4294967295u32; 8];
    if !native_chain::chain_verify_snapshot_range_ed25519(&start, &start_hash, &end_hash,
        77, &target, &records) {{ return 1; }}
    if native_chain::chain_verify_snapshot_range_ed25519(&start, &wrong, &end_hash,
        77, &target, &records) {{ return 2; }}
    if native_chain::chain_verify_snapshot_range_ed25519(&start, &start_hash, &end_hash,
        78, &target, &records) {{ return 3; }}
    {checks}
    let original = records[368];
    records[368] = original ^ 1u8;
    if native_chain::chain_verify_snapshot_range_ed25519(&start, &start_hash, &end_hash,
        77, &target, &records) {{ return 10; }}
    records[368] = original;
    let mut truncated: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < 431 {{ truncated.push(records[i]); i = i + 1; }}
    if native_chain::chain_verify_snapshot_range_ed25519(&start, &start_hash, &end_hash,
        77, &target, &truncated) {{ return 11; }}
    let old = start[100];
    start[100] = old ^ 1u8;
    if native_chain::chain_verify_snapshot_range_ed25519(&start, &start_hash, &end_hash,
        77, &target, &records) {{ return 12; }}
    0
}}
"""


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
            raise SystemExit(f"Snapshot range check failed: {result.returncode}")
    print("Snapshot range checks passed")


if __name__ == "__main__":
    main()
