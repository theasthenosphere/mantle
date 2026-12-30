#!/usr/bin/env python3
"""Check snapshot-backed fork adoption and registry continuity."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import KEYS, block_hash, record, root


def generate():
    genesis = bytes(range(32))
    checkpoint = (b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", 77, 0, 100) + genesis
                  + struct.pack(">Q6Q", 3, 100, 0, 0, 0, 0, 0))
    snapshot = b"UBEL-SNAP-v1\0" + struct.pack(">Q", len(checkpoint)) + checkpoint + b"".join(KEYS)
    digest = hashlib.sha256(snapshot).digest()
    future_cp = (b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", 77, 3, 100) + genesis
                 + struct.pack(">Q6Q", 3, 100, 0, 0, 0, 0, 0))
    future_snapshot = b"UBEL-SNAP-v1\0" + struct.pack(">Q", len(future_cp)) + future_cp + b"".join(KEYS)
    future_digest = hashlib.sha256(future_snapshot).digest()
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, genesis, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    h2 = block_hash(2, 102, 456, h1, r2)
    # Alternate valid work nonces yield distinct same-height tips.
    lower = next(h for n in range(10000) if (h := block_hash(2, 102, n, h1, r2)) < h2)
    higher = next(h for n in range(10000) if (h := block_hash(2, 102, n, h1, r2)) > h2)
    records = (record(1, 101, 123, genesis, r1, 0, 1, 0, 25)
               + record(2, 102, 456, h1, r2, 1, 2, 0, 10))
    future_record = record(4, 101, 123, genesis, r1, 0, 1, 0, 25)
    return f"""
fn check(cp: &Vec<u8>, digest: &[u32; 8], registry: &Vec<u8>, records: &Vec<u8>,
         current_height: u64, current_head: &[u32; 8], accept: bool) -> bool {{
    let mut b: Vec<u64> = Vec::new(); b.push(75);
    let mut n: Vec<u64> = Vec::new(); n.push(1); n.push(0); n.push(0);
    if current_height == 1 {{ b.push(25); b.push(0); }}
    else {{ b.push(15); b.push(10); n[1] = 1; }}
    let mut head: [u32; 8] = [0u32; 8];
    let mut i: usize = 0;
    while i < 8 {{ head[i] = current_head[i]; i = i + 1; }}
    let target: [u32; 8] = [4294967295u32; 8];
    let expected: [u32; 8] = {words(h2)};
    match native_chain::chain_snapshot_adopt_fork_ed25519(cp, digest, 77, current_height,
            &target, registry, records, &mut head, &mut b, &mut n) {{
        Some(meta) => {{
            if !accept || meta[0] != 2 || meta[1] != 102 {{ return false; }}
            b.len() == 3 && n.len() == 3 && b[0] == 75 && b[1] == 15 && b[2] == 10 &&
            n[0] == 1 && n[1] == 1 && n[2] == 0 && native_ledger::ledger_equal(&head, &expected)
        }},
        None => {{
            if accept {{ return false; }}
            if b.len() != 3 || n.len() != 3 || b[0] != 75 || n[0] != 1 || n[2] != 0 ||
               !native_ledger::ledger_equal(&head, current_head) {{ return false; }}
            if current_height == 1 {{ b[1] == 25 && b[2] == 0 && n[1] == 0 }}
            else {{ b[1] == 15 && b[2] == 10 && n[1] == 1 }}
        }},
    }}
}}

fn main() -> i32 {{
    {vec("cp", [str(v)+"u8" for v in snapshot], "u8")}
    {vec("records", [str(v)+"u8" for v in records], "u8")}
    {vec("registry", [str(v)+"u8" for v in b"".join(KEYS)], "u8")}
    let digest: [u32; 8] = {words(digest)};
    let h1: [u32; 8] = {words(h1)};
    let h2: [u32; 8] = {words(h2)};
    let lower: [u32; 8] = {words(lower)};
    let higher: [u32; 8] = {words(higher)};
    let wrong_digest: [u32; 8] = [0u32; 8];
    if !check(&cp, &digest, &registry, &records, 1, &h1, true) {{ return 1; }}
    if !check(&cp, &digest, &registry, &records, 2, &higher, true) {{ return 2; }}
    if !check(&cp, &digest, &registry, &records, 2, &lower, false) {{ return 3; }}
    if !check(&cp, &digest, &registry, &records, 2, &h2, false) {{ return 4; }}
    if !check(&cp, &wrong_digest, &registry, &records, 1, &h1, false) {{ return 5; }}
    {vec("future_cp", [str(v)+"u8" for v in future_snapshot], "u8")}
    {vec("future_record", [str(v)+"u8" for v in future_record], "u8")}
    let future_digest: [u32; 8] = {words(future_digest)};
    if !check(&future_cp, &future_digest, &registry, &future_record, 1, &h1, false) {{ return 7; }}
    let mut different_registry: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < registry.len() {{
        let mut value = registry[i];
        if i == 32 {{ value = value ^ 1u8; }}
        different_registry.push(value); i = i + 1;
    }}
    if !check(&cp, &digest, &different_registry, &records, 1, &h1, false) {{ return 8; }}
    // An unused account key changes while both candidate signatures remain valid.
    // The authenticated snapshot must still match the current registry.
    let key_offset: usize = cp.len() - 96 + 64;
    let saved_key = cp[key_offset];
    cp[key_offset] = saved_key ^ 1u8;
    let alternate_digest = native_ledger::sha256(&cp);
    if !check(&cp, &alternate_digest, &registry, &records, 1, &h1, false) {{ return 9; }}
    cp[key_offset] = saved_key;
    let saved = records[368];
    records[368] = saved ^ 1u8;
    if !check(&cp, &digest, &registry, &records, 1, &h1, false) {{ return 6; }}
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
            raise SystemExit(f"Snapshot fork adoption check failed: {result.returncode}")
    print("Snapshot fork adoption checks passed")


if __name__ == "__main__":
    main()
