#!/usr/bin/env python3
"""Check snapshot-anchored fork adoption against independently signed records."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import KEYS, block_hash, root
from test_chain_snapshot_range import digest, snapshot
from test_chain_snapshot_supply import fixture


def generate():
    start, records, final_head, final_balances = fixture([100, 0, 0])
    registry = b"".join(KEYS)
    parent = bytes(range(32))
    first_head = block_hash(1, 101, 123, parent, root([75, 25, 0], [1, 0, 0]))
    first = snapshot(1, 101, first_head, [75, 25, 0], [1, 0, 0], registry)
    final = snapshot(2, 102, final_head, final_balances, [1, 1, 0], registry)
    wrong_time = snapshot(0, 99, parent, [100, 0, 0], [0, 0, 0], registry)
    wrong_state = snapshot(0, 100, parent, [99, 1, 0], [0, 0, 0], registry)
    wrong_registry = snapshot(0, 100, parent, [100, 0, 0], [0, 0, 0],
                              registry[:-1] + bytes([registry[-1] ^ 1]))
    fixtures = [("start", start), ("first", first), ("wrong_time", wrong_time),
                ("wrong_state", wrong_state), ("wrong_registry", wrong_registry),
                ("records", records)]
    declarations = []
    for name, data in fixtures:
        declarations.append(vec(name, [str(v) + "u8" for v in data], "u8"))
        if name != "records":
            declarations.append(f"let {name}_digest: [u32; 8] = {words(digest(data))};")
    return f"""
fn rejected(ancestor: &Vec<u8>, ad: &[u32; 8], current: &Vec<u8>, cd: &[u32; 8],
    records: &Vec<u8>, supply: u64, ceiling: u64, step: u64) -> bool {{
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_adopt_fork_anchored_supply_policy_ed25519(
        ancestor, ad, current, cd, 77, &target, records, supply, ceiling, step) {{
        Some(_) => false, None => true,
    }}
}}
fn accepted(ancestor: &Vec<u8>, ad: &[u32; 8], current: &Vec<u8>, cd: &[u32; 8],
    records: &Vec<u8>, expected: &[u32; 8]) -> bool {{
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_adopt_fork_anchored_supply_policy_ed25519(
        ancestor, ad, current, cd, 77, &target, records, 100, 102, 1) {{
        Some(out) => {{
            let actual = native_ledger::sha256(&out);
            native_ledger::ledger_equal(&actual, expected)
        }},
        None => false,
    }}
}}
fn main() -> i32 {{
    {chr(10).join(declarations)}
    let expected: [u32; 8] = {words(digest(final))};
    let wrong: [u32; 8] = [0u32; 8];
    // Same-tip extension and an older authenticated ancestor.
    if !accepted(&start, &start_digest, &start, &start_digest, &records, &expected) {{ return 1; }}
    if !accepted(&start, &start_digest, &first, &first_digest, &records, &expected) {{ return 2; }}
    // The altered timestamp would otherwise allow both signed blocks with step 2.
    if !rejected(&wrong_time, &wrong_time_digest, &start, &start_digest, &records, 100, 102, 2) {{ return 3; }}
    if !rejected(&wrong_state, &wrong_state_digest, &start, &start_digest, &records, 100, 102, 1) ||
       !rejected(&wrong_registry, &wrong_registry_digest, &start, &start_digest, &records, 100, 102, 1) ||
       !rejected(&start, &wrong, &start, &start_digest, &records, 100, 102, 1) ||
       !rejected(&start, &start_digest, &start, &wrong, &records, 100, 102, 1) {{ return 4; }}
    if !rejected(&start, &start_digest, &start, &start_digest, &records, 99, 102, 1) ||
       !rejected(&start, &start_digest, &start, &start_digest, &records, 100, 101, 1) ||
       !rejected(&start, &start_digest, &start, &start_digest, &records, 100, 102, 0) {{ return 5; }}
    records[368] = records[368] ^ 1u8;
    if !rejected(&start, &start_digest, &first, &first_digest, &records, 100, 102, 1) {{ return 6; }}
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
            raise SystemExit(f"Anchored fork check failed: {result.returncode}")
    print("Anchored fork checks passed")


if __name__ == "__main__":
    main()
