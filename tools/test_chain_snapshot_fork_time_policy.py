#!/usr/bin/env python3
"""Check policy-bound fork adoption against independently signed branches."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import KEYS, block_hash, record, root
from test_chain_snapshot_range import digest, snapshot


def generate():
    parent = bytes(range(32))
    registry = b"".join(KEYS)
    start = snapshot(0, 100, parent, [100, 0, 0], [0, 0, 0], registry)
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, parent, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    h2 = block_hash(2, 102, 456, h1, r2)
    h2_jump = block_hash(2, 103, 456, h1, r2)
    first = record(1, 101, 123, parent, r1, 0, 1, 0, 25)
    records = first + record(2, 102, 456, h1, r2, 1, 2, 0, 10)
    jump = first + record(2, 103, 456, h1, r2, 1, 2, 0, 10)
    return f"""
fn check(start: &Vec<u8>, digest: &[u32; 8], registry: &Vec<u8>, records: &Vec<u8>,
    current_height: u64, current: &[u32; 8], expected: &[u32; 8], ceiling: u64,
    step: u64, accept: bool, final_time: u64) -> bool {{
    let mut b: Vec<u64> = Vec::new(); b.push(75);
    let mut n: Vec<u64> = Vec::new(); n.push(1); n.push(0); n.push(0);
    if current_height == 1 {{ b.push(25); b.push(0); }}
    else {{ b.push(15); b.push(10); n[1] = 1; }}
    let mut head: [u32; 8] = [0u32; 8];
    let mut i: usize = 0;
    while i < 8 {{ head[i] = current[i]; i = i + 1; }}
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_adopt_fork_time_policy_ed25519(start, digest, 77,
            current_height, &target, registry, records, &mut head, &mut b, &mut n, ceiling, step) {{
        Some(meta) => {{
            accept && meta[0] == 2 && meta[1] == final_time && b.len() == 3 && n.len() == 3 &&
            b[0] == 75 && b[1] == 15 && b[2] == 10 && n[0] == 1 && n[1] == 1 && n[2] == 0 &&
            native_ledger::ledger_equal(&head, expected)
        }},
        None => {{
            if accept || b.len() != 3 || n.len() != 3 || b[0] != 75 || n[0] != 1 || n[2] != 0 ||
               !native_ledger::ledger_equal(&head, current) {{ return false; }}
            if current_height == 1 {{ b[1] == 25 && b[2] == 0 && n[1] == 0 }}
            else {{ b[1] == 15 && b[2] == 10 && n[1] == 1 }}
        }},
    }}
}}

fn main() -> i32 {{
    {vec("start", [str(v)+"u8" for v in start], "u8")}
    {vec("registry", [str(v)+"u8" for v in registry], "u8")}
    {vec("records", [str(v)+"u8" for v in records], "u8")}
    {vec("jump", [str(v)+"u8" for v in jump], "u8")}
    let start_hash: [u32; 8] = {words(digest(start))};
    let h1: [u32; 8] = {words(h1)};
    let h2: [u32; 8] = {words(h2)};
    let h2_jump: [u32; 8] = {words(h2_jump)};
    let wrong: [u32; 8] = [0u32; 8];
    if !check(&start, &start_hash, &registry, &records, 1, &h1, &h2, 102, 1, true, 102) {{ return 1; }}
    if !check(&start, &start_hash, &registry, &jump, 1, &h1, &h2_jump, 103, 1, false, 103) {{ return 2; }}
    if !check(&start, &start_hash, &registry, &jump, 1, &h1, &h2_jump, 103, 2, true, 103) {{ return 3; }}
    if !check(&start, &start_hash, &registry, &jump, 1, &h1, &h2_jump, 102, 2, false, 103) {{ return 4; }}
    if !check(&start, &start_hash, &registry, &records, 2, &h2, &h2, 102, 1, false, 102) {{ return 5; }}
    if !check(&start, &wrong, &registry, &records, 1, &h1, &h2, 102, 1, false, 102) {{ return 6; }}
    let saved = registry[64];
    registry[64] = saved ^ 1u8;
    if !check(&start, &start_hash, &registry, &records, 1, &h1, &h2, 102, 1, false, 102) {{ return 7; }}
    registry[64] = saved;
    let sig = records[368];
    records[368] = sig ^ 1u8;
    if !check(&start, &start_hash, &registry, &records, 1, &h1, &h2, 102, 1, false, 102) {{ return 8; }}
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
            raise SystemExit(f"Policy fork check failed: {result.returncode}")
    print("Policy-bound fork adoption checks passed")


if __name__ == "__main__":
    main()
