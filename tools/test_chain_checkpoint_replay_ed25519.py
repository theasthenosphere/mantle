#!/usr/bin/env python3
"""Check atomic checkpoint restoration and signed replay against wire fixtures."""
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
    digest = hashlib.sha256(checkpoint).digest()
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, genesis, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    h2 = block_hash(2, 102, 456, h1, r2)
    records = (record(1, 101, 123, genesis, r1, 0, 1, 0, 25)
               + record(2, 102, 456, h1, r2, 1, 2, 0, 10))
    return f"""
fn rejected(cp: &Vec<u8>, digest: &[u32; 8], chain: u64, registry: &Vec<u8>,
            records: &Vec<u8>) -> bool {{
    let sentinel: [u32; 8] = [123u32; 8];
    let mut head: [u32; 8] = [123u32; 8];
    let mut balances: Vec<u64> = Vec::new();
    let mut nonces: Vec<u64> = Vec::new();
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_checkpoint_replay_ed25519(cp, digest, chain, &target, registry,
            records, &mut head, &mut balances, &mut nonces) {{
        Some(_) => {{ return false; }}, None => {{}},
    }}
    balances.len() == 0 && nonces.len() == 0 && native_ledger::ledger_equal(&head, &sentinel)
}}

fn main() -> i32 {{
    {vec("cp", [str(v)+"u8" for v in checkpoint], "u8")}
    {vec("records", [str(v)+"u8" for v in records], "u8")}
    {vec("registry", [str(v)+"u8" for v in b"".join(KEYS)], "u8")}
    let digest: [u32; 8] = {words(digest)};
    let expected: [u32; 8] = {words(h2)};
    let target: [u32; 8] = [4294967295u32; 8];
    if !rejected(&cp, &digest, 78, &registry, &records) {{ return 1; }}
    let wrong: [u32; 8] = [0u32; 8];
    if !rejected(&cp, &wrong, 77, &registry, &records) {{ return 2; }}
    // Height, timestamp, head, balance and nonce are covered by the digest.
    let mut positions: Vec<usize> = Vec::new();
    positions.push(21); positions.push(29); positions.push(37);
    positions.push(77); positions.push(85);
    let mut i: usize = 0;
    while i < positions.len() {{
        let p = positions[i];
        let original = cp[p];
        cp[p] = original ^ 1u8;
        if !rejected(&cp, &digest, 77, &registry, &records) {{ return 3; }}
        cp[p] = original;
        i = i + 1;
    }}
    let original_sig = records[368];
    records[368] = original_sig ^ 1u8;
    if !rejected(&cp, &digest, 77, &registry, &records) {{ return 4; }}
    records[368] = original_sig;
    let original_key = registry[32];
    registry[32] = original_key ^ 1u8;
    if !rejected(&cp, &digest, 77, &registry, &records) {{ return 5; }}
    registry[32] = original_key;

    let mut head: [u32; 8] = [123u32; 8];
    let mut balances: Vec<u64> = Vec::new();
    let mut nonces: Vec<u64> = Vec::new();
    match native_chain::chain_checkpoint_replay_ed25519(&cp, &digest, 77, &target,
            &registry, &records, &mut head, &mut balances, &mut nonces) {{
        Some(meta) => {{ if meta[0] != 2 || meta[1] != 102 {{ return 6; }} }},
        None => {{ return 7; }},
    }}
    if balances.len() != 3 || nonces.len() != 3 || balances[0] != 75 ||
       balances[1] != 15 || balances[2] != 10 || nonces[0] != 1 || nonces[1] != 1 ||
       nonces[2] != 0 || !native_ledger::ledger_equal(&head, &expected) {{ return 8; }}
    // Existing outputs must not be overwritten, even for a valid checkpoint.
    match native_chain::chain_checkpoint_replay_ed25519(&cp, &digest, 77, &target,
            &registry, &records, &mut head, &mut balances, &mut nonces) {{
        Some(_) => {{ return 9; }}, None => {{}},
    }}
    if balances.len() != 3 || nonces.len() != 3 || balances[0] != 75 ||
       balances[1] != 15 || balances[2] != 10 || nonces[0] != 1 || nonces[1] != 1 ||
       nonces[2] != 0 || !native_ledger::ledger_equal(&head, &expected) {{ return 10; }}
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
            raise SystemExit(f"Checkpoint replay failed: {result.returncode}")
    print("Atomic checkpoint replay checks passed")


if __name__ == "__main__":
    main()
