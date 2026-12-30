#!/usr/bin/env python3
"""Check opt-in timestamp bounds against independently signed block fixtures."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import KEYS, block_hash, record, root


def generate():
    parent = bytes(range(32))
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, parent, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    h2 = block_hash(2, 102, 456, h1, r2)
    records = (record(1, 101, 123, parent, r1, 0, 1, 0, 25)
               + record(2, 102, 456, h1, r2, 1, 2, 0, 10))
    overflow = record(1, 101, 123, parent,
                      root([2**64 - 26, 26, 0], [1, 0, 0]), 0, 1, 0, 25)
    return f"""
fn rejected(records: &Vec<u8>, registry: &Vec<u8>, ceiling: u64, step: u64) -> bool {{
    let mut b: Vec<u64> = Vec::new(); b.push(100); b.push(0); b.push(0);
    let mut n: Vec<u64> = Vec::new(); n.push(0); n.push(0); n.push(0);
    let mut head: [u32; 8] = {words(parent)};
    let original: [u32; 8] = {words(parent)};
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_replay_ed25519_time_policy(&mut b, &mut n, &mut head,
            77, 0, 100, &target, registry, records, ceiling, step) {{
        Some(_) => {{ return false; }}, None => {{}},
    }}
    b.len() == 3 && n.len() == 3 && b[0] == 100 && b[1] == 0 && b[2] == 0 &&
    n[0] == 0 && n[1] == 0 && n[2] == 0 && native_ledger::ledger_equal(&head, &original)
}}

fn main() -> i32 {{
    {vec("records", [str(v)+"u8" for v in records], "u8")}
    {vec("registry", [str(v)+"u8" for v in b"".join(KEYS)], "u8")}
    {vec("overflow", [str(v)+"u8" for v in overflow], "u8")}
    let mut supply_b: Vec<u64> = Vec::new(); supply_b.push(100); supply_b.push(0); supply_b.push(0);
    let mut supply_n: Vec<u64> = Vec::new(); supply_n.push(0); supply_n.push(0); supply_n.push(0);
    let mut supply_head: [u32; 8] = {words(parent)};
    let initial_head: [u32; 8] = {words(parent)};
    let supply_target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_replay_ed25519_supply_policy(&mut supply_b, &mut supply_n,
        &mut supply_head, 77, 0, 100, &supply_target, &registry, &records, 99, 102, 1) {{
        Some(_) => {{ return 11; }}, None => {{}},
    }}
    // A bad signature in the second block must roll back the whole batch.
    records[368] = records[368] ^ 1u8;
    match native_chain::chain_replay_ed25519_supply_policy(&mut supply_b, &mut supply_n,
        &mut supply_head, 77, 0, 100, &supply_target, &registry, &records, 100, 102, 1) {{
        Some(_) => {{ return 12; }}, None => {{}},
    }}
    records[368] = records[368] ^ 1u8;
    if supply_b[0] != 100 || supply_b[1] != 0 || supply_b[2] != 0 ||
       supply_n[0] != 0 || supply_n[1] != 0 || supply_n[2] != 0 ||
       !native_ledger::ledger_equal(&supply_head, &initial_head) {{ return 13; }}
    match native_chain::chain_replay_ed25519_supply_policy(&mut supply_b, &mut supply_n,
        &mut supply_head, 77, 0, 100, &supply_target, &registry, &records, 100, 102, 1) {{
        Some(meta) => {{ if meta[0] != 2 || meta[1] != 102 {{ return 14; }} }},
        None => {{ return 15; }},
    }}
    let final_head: [u32; 8] = {words(h2)};
    if supply_b[0] != 75 || supply_b[1] != 15 || supply_b[2] != 10 ||
       supply_n[0] != 1 || supply_n[1] != 1 || supply_n[2] != 0 ||
       !native_ledger::ledger_equal(&supply_head, &final_head) {{ return 16; }}
    let mut overflow_b: Vec<u64> = Vec::new();
    overflow_b.push(18446744073709551615u64); overflow_b.push(1); overflow_b.push(0);
    let mut overflow_n: Vec<u64> = Vec::new(); overflow_n.push(0); overflow_n.push(0); overflow_n.push(0);
    let mut overflow_head: [u32; 8] = {words(parent)};
    match native_chain::chain_replay_ed25519_supply_policy(&mut overflow_b, &mut overflow_n,
        &mut overflow_head, 77, 0, 100, &supply_target, &registry, &overflow, 0, 102, 1) {{
        Some(_) => {{ return 17; }}, None => {{}},
    }}
    if overflow_b[0] != 18446744073709551615u64 || overflow_b[1] != 1 ||
       overflow_n[0] != 0 || !native_ledger::ledger_equal(&overflow_head, &initial_head) {{ return 18; }}
    // The same signed record is valid under the legacy replay rules.
    match native_chain::chain_replay_ed25519_time_policy(&mut overflow_b, &mut overflow_n,
        &mut overflow_head, 77, 0, 100, &supply_target, &registry, &overflow, 102, 1) {{
        Some(_) => {{}}, None => {{ return 19; }},
    }}
    if !rejected(&records, &registry, 101, 1) || !rejected(&records, &registry, 102, 0) ||
       !rejected(&records, &registry, 100, 2) {{ return 1; }}
    // A validly signed second transfer with a larger timestamp jump.
    let old = records[231];
    records[231] = 103u8;
    if !rejected(&records, &registry, 103, 1) {{ return 2; }}
    records[231] = old;
    let first_time = records[15];
    records[15] = 99u8;
    if !rejected(&records, &registry, 102, 18446744073709551615u64) {{ return 10; }}
    records[15] = first_time;
    let mut single: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < 216 {{ single.push(records[i]); i = i + 1; }}
    // The legacy API accepts a terminal timestamp. The opt-in policy rejects
    // it even with the largest possible ceiling and increment.
    i = 8;
    while i < 16 {{ single[i] = 255u8; i = i + 1; }}
    if !rejected(&single, &registry, 18446744073709551615u64, 18446744073709551615u64) {{ return 3; }}
    let mut b: Vec<u64> = Vec::new(); b.push(100); b.push(0); b.push(0);
    let mut n: Vec<u64> = Vec::new(); n.push(0); n.push(0); n.push(0);
    let mut head: [u32; 8] = {words(parent)};
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_replay_ed25519(&mut b, &mut n, &mut head, 77, 0, 100,
            &target, &registry, &single) {{
        Some(meta) => {{ if meta[1] != 18446744073709551615u64 {{ return 4; }} }},
        None => {{ return 5; }},
    }}
    let mut good_b: Vec<u64> = Vec::new(); good_b.push(100); good_b.push(0); good_b.push(0);
    let mut good_n: Vec<u64> = Vec::new(); good_n.push(0); good_n.push(0); good_n.push(0);
    let mut good_head: [u32; 8] = {words(parent)};
    let expected: [u32; 8] = {words(h2)};
    match native_chain::chain_replay_ed25519_time_policy(&mut good_b, &mut good_n, &mut good_head,
        77, 0, 100, &target, &registry, &records, 102, 1) {{
        Some(meta) => {{ if meta[0] != 2 || meta[1] != 102 {{ return 6; }} }},
        None => {{ return 7; }},
    }}
    if good_b[0] != 75 || good_b[1] != 15 || good_b[2] != 10 ||
       good_n[0] != 1 || good_n[1] != 1 || good_n[2] != 0 ||
       !native_ledger::ledger_equal(&good_head, &expected) {{ return 8; }}
    let mut malformed: Vec<u8> = Vec::new(); malformed.push(0u8);
    if !rejected(&malformed, &registry, 102, 1) {{ return 9; }}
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
            raise SystemExit(f"Time policy check failed: {result.returncode}")
    print("Timestamp policy checks passed")


if __name__ == "__main__":
    main()
