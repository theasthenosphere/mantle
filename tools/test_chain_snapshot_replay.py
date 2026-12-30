#!/usr/bin/env python3
"""Check atomic replay using only the registry committed in a snapshot."""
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
    registry = b"".join(KEYS)
    checkpoint = (b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", 77, 0, 100) + genesis
                  + struct.pack(">Q6Q", 3, 100, 0, 0, 0, 0, 0))
    snapshot = b"UBEL-SNAP-v1\0" + struct.pack(">Q", len(checkpoint)) + checkpoint + registry
    digest = hashlib.sha256(snapshot).digest()
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, genesis, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    h2 = block_hash(2, 102, 456, h1, r2)
    records = (record(1, 101, 123, genesis, r1, 0, 1, 0, 25)
               + record(2, 102, 456, h1, r2, 1, 2, 0, 10))
    return f"""
fn rejected(snapshot: &Vec<u8>, digest: &[u32; 8], chain: u64, records: &Vec<u8>) -> bool {{
    let mut head: [u32; 8] = [123u32; 8];
    let sentinel: [u32; 8] = [123u32; 8];
    let mut b: Vec<u64> = Vec::new();
    let mut n: Vec<u64> = Vec::new();
    let mut r: Vec<u8> = Vec::new();
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_replay_ed25519(snapshot, digest, chain, &target,
            records, &mut head, &mut b, &mut n, &mut r) {{
        Some(_) => {{ return false; }}, None => {{}},
    }}
    b.len() == 0 && n.len() == 0 && r.len() == 0 && native_ledger::ledger_equal(&head, &sentinel)
}}

fn main() -> i32 {{
    {vec("snapshot", [str(v)+"u8" for v in snapshot], "u8")}
    {vec("records", [str(v)+"u8" for v in records], "u8")}
    {vec("expected_registry", [str(v)+"u8" for v in registry], "u8")}
    let digest: [u32; 8] = {words(digest)};
    let expected_head: [u32; 8] = {words(h2)};
    let target: [u32; 8] = [4294967295u32; 8];
    let wrong: [u32; 8] = [0u32; 8];
    if !rejected(&snapshot, &digest, 78, &records) ||
       !rejected(&snapshot, &wrong, 77, &records) {{ return 1; }}
    let saved = snapshot[119];
    snapshot[119] = saved ^ 1u8;
    if !rejected(&snapshot, &digest, 77, &records) {{ return 2; }}
    snapshot[119] = saved;
    // The second sender's key is part of the snapshot, not a separate input.
    let key_offset: usize = snapshot.len() - 96 + 32;
    let key_byte = snapshot[key_offset];
    snapshot[key_offset] = key_byte ^ 1u8;
    if !rejected(&snapshot, &digest, 77, &records) {{ return 3; }}
    // Even when a different snapshot is authenticated, its keys must verify
    // the candidate signatures.
    let changed_digest = native_ledger::sha256(&snapshot);
    if !rejected(&snapshot, &changed_digest, 77, &records) {{ return 4; }}
    snapshot[key_offset] = key_byte;
    let sig_byte = records[368];
    records[368] = sig_byte ^ 1u8;
    if !rejected(&snapshot, &digest, 77, &records) {{ return 5; }}
    records[368] = sig_byte;
    let mut head: [u32; 8] = [123u32; 8];
    let mut b: Vec<u64> = Vec::new();
    let mut n: Vec<u64> = Vec::new();
    let mut r: Vec<u8> = Vec::new();
    match native_chain::chain_snapshot_replay_ed25519(&snapshot, &digest, 77, &target,
            &records, &mut head, &mut b, &mut n, &mut r) {{
        Some(meta) => {{ if meta[0] != 2 || meta[1] != 102 {{ return 6; }} }},
        None => {{ return 7; }},
    }}
    if b.len() != 3 || n.len() != 3 || r.len() != 96 || b[0] != 75 || b[1] != 15 ||
       b[2] != 10 || n[0] != 1 || n[1] != 1 || n[2] != 0 ||
       !native_ledger::ledger_equal(&head, &expected_head) {{ return 8; }}
    let mut i: usize = 0;
    while i < 96 {{ if r[i] != expected_registry[i] {{ return 9; }} i = i + 1; }}
    match native_chain::chain_snapshot_replay_ed25519(&snapshot, &digest, 77, &target,
            &records, &mut head, &mut b, &mut n, &mut r) {{
        Some(_) => {{ return 10; }}, None => {{}},
    }}
    if b.len() != 3 || n.len() != 3 || r.len() != 96 || b[0] != 75 || n[1] != 1 ||
       r[32] != expected_registry[32] || !native_ledger::ledger_equal(&head, &expected_head) {{ return 11; }}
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
            raise SystemExit(f"Snapshot replay failed: {result.returncode}")
    print("Atomic snapshot replay checks passed")


if __name__ == "__main__":
    main()
