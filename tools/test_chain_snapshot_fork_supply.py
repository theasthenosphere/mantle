#!/usr/bin/env python3
"""Check fixed-supply fork adoption against independently signed branches."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import KEYS, block_hash, root
from test_chain_snapshot_range import digest
from test_chain_snapshot_supply import fixture, MAX


def generate():
    start, records, h2, _ = fixture([100, 0, 0])
    overflow, overflow_records, _, _ = fixture([MAX, 1, 0])
    parent = bytes(range(32))
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, parent, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    lower = next(h for n in range(10000) if (h := block_hash(2, 102, n, h1, r2)) < h2)
    higher = next(h for n in range(10000) if (h := block_hash(2, 102, n, h1, r2)) > h2)
    return f"""
fn check(snapshot: &Vec<u8>, digest: &[u32; 8], registry: &Vec<u8>, records: &Vec<u8>,
    height: u64, current: &[u32; 8], expected: &[u32; 8], supply: u64, ceiling: u64,
    bad_current: bool, accept: bool) -> bool {{
    let mut b: Vec<u64> = Vec::new(); b.push(75);
    let mut n: Vec<u64> = Vec::new(); n.push(1); n.push(0); n.push(0);
    if height == 1 {{ b.push(25); b.push(0); }}
    else {{ b.push(15); b.push(10); n[1] = 1; }}
    if supply == 18446744073709551615u64 {{ b[0] = 18446744073709551590u64; b[1] = 25; }}
    if bad_current {{ b[0] = 74; }}
    let mut head: [u32; 8] = [0u32; 8];
    let mut i: usize = 0;
    while i < 8 {{ head[i] = current[i]; i = i + 1; }}
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_adopt_fork_supply_policy_ed25519(snapshot, digest, 77,
        height, &target, registry, records, supply, ceiling, 1, &mut head, &mut b, &mut n) {{
        Some(meta) => {{
            accept && meta[0] == 2 && meta[1] == 102 && b.len() == 3 && n.len() == 3 &&
            b[0] == 75 && b[1] == 15 && b[2] == 10 && n[0] == 1 && n[1] == 1 && n[2] == 0 &&
            native_ledger::ledger_equal(&head, expected)
        }},
        None => {{
            if accept || b.len() != 3 || n.len() != 3 ||
               !native_ledger::ledger_equal(&head, current) || n[0] != 1 || n[2] != 0 {{ return false; }}
            if supply == 18446744073709551615u64 {{
                return b[0] == 18446744073709551590u64 && b[1] == 25 && b[2] == 0 && n[1] == 0;
            }}
            if bad_current {{ if b[0] != 74 {{ return false; }} }} else if b[0] != 75 {{ return false; }}
            if height == 1 {{ b[1] == 25 && b[2] == 0 && n[1] == 0 }}
            else {{ b[1] == 15 && b[2] == 10 && n[1] == 1 }}
        }},
    }}
}}

fn main() -> i32 {{
    {vec("start", [str(v)+"u8" for v in start], "u8")}
    {vec("records", [str(v)+"u8" for v in records], "u8")}
    {vec("overflow", [str(v)+"u8" for v in overflow], "u8")}
    {vec("overflow_records", [str(v)+"u8" for v in overflow_records], "u8")}
    {vec("registry", [str(v)+"u8" for v in b"".join(KEYS)], "u8")}
    let d: [u32; 8] = {words(digest(start))};
    let od: [u32; 8] = {words(digest(overflow))};
    let h1: [u32; 8] = {words(h1)};
    let h2: [u32; 8] = {words(h2)};
    let lower: [u32; 8] = {words(lower)};
    let higher: [u32; 8] = {words(higher)};
    let wrong: [u32; 8] = [0u32; 8];
    if !check(&start, &d, &registry, &records, 1, &h1, &h2, 100, 102, false, true) {{ return 1; }}
    if !check(&start, &d, &registry, &records, 2, &higher, &h2, 100, 102, false, true) {{ return 2; }}
    if !check(&start, &d, &registry, &records, 2, &lower, &h2, 100, 102, false, false) {{ return 3; }}
    if !check(&start, &d, &registry, &records, 1, &h1, &h2, 99, 102, false, false) ||
       !check(&start, &d, &registry, &records, 1, &h1, &h2, 100, 102, true, false) ||
       !check(&start, &d, &registry, &records, 1, &h1, &h2, 100, 101, false, false) ||
       !check(&start, &wrong, &registry, &records, 1, &h1, &h2, 100, 102, false, false) {{ return 4; }}
    // A fully signed, authenticated candidate with aggregate supply 2^64
    // cannot be adopted into a chain configured for any u64 supply.
    if !check(&overflow, &od, &registry, &overflow_records, 1, &h1, &h2,
        {MAX}u64, 102, false, false) {{ return 5; }}
    registry[64] = registry[64] ^ 1u8;
    if !check(&start, &d, &registry, &records, 1, &h1, &h2, 100, 102, false, false) {{ return 6; }}
    registry[64] = registry[64] ^ 1u8;
    records[368] = records[368] ^ 1u8;
    if !check(&start, &d, &registry, &records, 1, &h1, &h2, 100, 102, false, false) {{ return 7; }}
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
            raise SystemExit(f"Fixed-supply fork check failed: {result.returncode}")
    print("Fixed-supply fork adoption checks passed")


if __name__ == "__main__":
    main()
