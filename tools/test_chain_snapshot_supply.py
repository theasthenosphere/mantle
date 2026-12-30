#!/usr/bin/env python3
"""Check fixed-supply snapshot replay with independent signed fixtures."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import KEYS, block_hash, record, root
from test_chain_snapshot_range import digest, snapshot

MAX = 2**64 - 1


def fixture(initial):
    parent = bytes(range(32))
    registry = b"".join(KEYS)
    start = snapshot(0, 100, parent, initial, [0, 0, 0], registry)
    b1 = [initial[0]-25, initial[1]+25, initial[2]]
    r1 = root(b1, [1, 0, 0])
    h1 = block_hash(1, 101, 123, parent, r1)
    b2 = [b1[0], b1[1]-10, b1[2]+10]
    r2 = root(b2, [1, 1, 0])
    h2 = block_hash(2, 102, 456, h1, r2)
    records = (record(1, 101, 123, parent, r1, 0, 1, 0, 25)
               + record(2, 102, 456, h1, r2, 1, 2, 0, 10))
    return start, records, h2, b2


def generate():
    normal, nr, nh, nb = fixture([100, 0, 0])
    overflow, orecs, _, _ = fixture([MAX, 1, 0])
    maximum, mr, mh, mb = fixture([MAX-1, 1, 0])
    return f"""
fn rejected(snapshot: &Vec<u8>, hash: &[u32; 8], records: &Vec<u8>, supply: u64,
    ceiling: u64, step: u64) -> bool {{
    let mut head: [u32; 8] = [123u32; 8];
    let sentinel: [u32; 8] = [123u32; 8];
    let mut b: Vec<u64> = Vec::new();
    let mut n: Vec<u64> = Vec::new();
    let mut r: Vec<u8> = Vec::new();
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_replay_ed25519_supply_policy(snapshot, hash, 77, &target,
            records, supply, ceiling, step, &mut head, &mut b, &mut n, &mut r) {{
        Some(_) => {{ return false; }}, None => {{}},
    }}
    b.len() == 0 && n.len() == 0 && r.len() == 0 && native_ledger::ledger_equal(&head, &sentinel)
}}

fn accepted(snapshot: &Vec<u8>, hash: &[u32; 8], records: &Vec<u8>, supply: u64,
    expected_head: &[u32; 8], b0: u64, b1: u64, b2: u64) -> bool {{
    let mut head: [u32; 8] = [123u32; 8];
    let mut b: Vec<u64> = Vec::new();
    let mut n: Vec<u64> = Vec::new();
    let mut r: Vec<u8> = Vec::new();
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_replay_ed25519_supply_policy(snapshot, hash, 77, &target,
            records, supply, 102, 1, &mut head, &mut b, &mut n, &mut r) {{
        Some(meta) => {{
            meta[0] == 2 && meta[1] == 102 && b.len() == 3 && n.len() == 3 && r.len() == 96 &&
            b[0] == b0 && b[1] == b1 && b[2] == b2 && n[0] == 1 && n[1] == 1 && n[2] == 0 &&
            native_ledger::ledger_equal(&head, expected_head)
        }},
        None => false,
    }}
}}

fn main() -> i32 {{
    {vec("normal", [str(v)+"u8" for v in normal], "u8")}
    {vec("nr", [str(v)+"u8" for v in nr], "u8")}
    {vec("overflow", [str(v)+"u8" for v in overflow], "u8")}
    {vec("orecs", [str(v)+"u8" for v in orecs], "u8")}
    {vec("maximum", [str(v)+"u8" for v in maximum], "u8")}
    {vec("mr", [str(v)+"u8" for v in mr], "u8")}
    let nh: [u32; 8] = {words(nh)};
    let mh: [u32; 8] = {words(mh)};
    let nd: [u32; 8] = {words(digest(normal))};
    let od: [u32; 8] = {words(digest(overflow))};
    let md: [u32; 8] = {words(digest(maximum))};
    if !accepted(&normal, &nd, &nr, 100, &nh, {nb[0]}u64, {nb[1]}u64, {nb[2]}u64) {{ return 1; }}
    if !accepted(&maximum, &md, &mr, {MAX}u64, &mh, {mb[0]}u64, {mb[1]}u64, {mb[2]}u64) {{ return 2; }}
    if !rejected(&normal, &nd, &nr, 99, 102, 1) ||
       !rejected(&normal, &nd, &nr, 101, 102, 1) ||
       !rejected(&normal, &nd, &nr, 100, 101, 1) ||
       !rejected(&normal, &nd, &nr, 100, 102, 0) {{ return 3; }}
    // The overflow snapshot has valid signatures, roots and replay records.
    // Ordinary replay succeeds, but no u64 fixed supply can represent it.
    let mut h: [u32; 8] = [0u32; 8];
    let mut b: Vec<u64> = Vec::new();
    let mut n: Vec<u64> = Vec::new();
    let mut r: Vec<u8> = Vec::new();
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_replay_ed25519(&overflow, &od, 77, &target, &orecs,
            &mut h, &mut b, &mut n, &mut r) {{
        Some(meta) => {{ if meta[0] != 2 {{ return 4; }} }},
        None => {{ return 5; }},
    }}
    if !rejected(&overflow, &od, &orecs, {MAX}u64, 102, 1) {{ return 6; }}
    let old = nr[368];
    nr[368] = old ^ 1u8;
    if !rejected(&normal, &nd, &nr, 100, 102, 1) {{ return 7; }}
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
            raise SystemExit(f"Supply policy check failed: {result.returncode}")
    print("Fixed-supply snapshot replay checks passed")


if __name__ == "__main__":
    main()
