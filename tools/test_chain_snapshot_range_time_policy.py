#!/usr/bin/env python3
"""Check timestamp-policy snapshot range verification against signed fixtures."""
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
    end = snapshot(2, 102, h2, [75, 15, 10], [1, 1, 0], registry)
    end_jump = snapshot(2, 103, h2_jump, [75, 15, 10], [1, 1, 0], registry)
    first = record(1, 101, 123, parent, r1, 0, 1, 0, 25)
    records = first + record(2, 102, 456, h1, r2, 1, 2, 0, 10)
    jump = first + record(2, 103, 456, h1, r2, 1, 2, 0, 10)
    return f"""
fn main() -> i32 {{
    {vec("start", [str(v)+"u8" for v in start], "u8")}
    {vec("records", [str(v)+"u8" for v in records], "u8")}
    {vec("jump", [str(v)+"u8" for v in jump], "u8")}
    let start_hash: [u32; 8] = {words(digest(start))};
    let end_hash: [u32; 8] = {words(digest(end))};
    let jump_hash: [u32; 8] = {words(digest(end_jump))};
    let wrong: [u32; 8] = [0u32; 8];
    let target: [u32; 8] = [4294967295u32; 8];
    if !native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &start_hash,
        &end_hash, 77, &target, &records, 100, 102, 1) {{ return 9; }}
    if native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &start_hash,
        &end_hash, 77, &target, &records, 99, 102, 1) ||
       native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &start_hash,
        &end_hash, 77, &target, &records, 101, 102, 1) ||
       native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &wrong,
        &end_hash, 77, &target, &records, 100, 102, 1) ||
       native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &start_hash,
        &wrong, 77, &target, &records, 100, 102, 1) ||
       native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &start_hash,
        &end_hash, 78, &target, &records, 100, 102, 1) ||
       native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &start_hash,
        &end_hash, 77, &wrong, &records, 100, 102, 1) ||
       native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &start_hash,
        &end_hash, 77, &target, &records, 100, 101, 1) ||
       native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &start_hash,
        &end_hash, 77, &target, &records, 100, 102, 0) {{ return 10; }}
    if native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &start_hash,
        &jump_hash, 77, &target, &jump, 100, 103, 1) ||
       !native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &start_hash,
        &jump_hash, 77, &target, &jump, 100, 103, 2) {{ return 11; }}
    if !native_chain::chain_verify_snapshot_range_time_policy_ed25519(&start, &start_hash,
        &end_hash, 77, &target, &records, 102, 1) {{ return 1; }}
    if native_chain::chain_verify_snapshot_range_time_policy_ed25519(&start, &start_hash,
        &end_hash, 77, &target, &records, 101, 1) {{ return 2; }}
    if native_chain::chain_verify_snapshot_range_time_policy_ed25519(&start, &start_hash,
        &end_hash, 77, &target, &records, 102, 0) {{ return 3; }}
    // The jump is a valid legacy range with a separately committed endpoint.
    if !native_chain::chain_verify_snapshot_range_ed25519(&start, &start_hash,
        &jump_hash, 77, &target, &jump) {{ return 4; }}
    if native_chain::chain_verify_snapshot_range_time_policy_ed25519(&start, &start_hash,
        &jump_hash, 77, &target, &jump, 103, 1) {{ return 5; }}
    if !native_chain::chain_verify_snapshot_range_time_policy_ed25519(&start, &start_hash,
        &jump_hash, 77, &target, &jump, 103, 2) {{ return 6; }}
    if native_chain::chain_verify_snapshot_range_time_policy_ed25519(&start, &wrong,
        &end_hash, 77, &target, &records, 102, 1) ||
       native_chain::chain_verify_snapshot_range_time_policy_ed25519(&start, &start_hash,
        &wrong, 77, &target, &records, 102, 1) ||
       native_chain::chain_verify_snapshot_range_time_policy_ed25519(&start, &start_hash,
        &end_hash, 78, &target, &records, 102, 1) {{ return 7; }}
    let saved = records[368];
    records[368] = saved ^ 1u8;
    if native_chain::chain_verify_snapshot_range_supply_policy_ed25519(&start, &start_hash,
        &end_hash, 77, &target, &records, 100, 102, 1) {{ return 12; }}
    if native_chain::chain_verify_snapshot_range_time_policy_ed25519(&start, &start_hash,
        &end_hash, 77, &target, &records, 102, 1) {{ return 8; }}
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
            raise SystemExit(f"Policy-bound range check failed: {result.returncode}")
    print("Policy-bound snapshot range checks passed")


if __name__ == "__main__":
    main()
