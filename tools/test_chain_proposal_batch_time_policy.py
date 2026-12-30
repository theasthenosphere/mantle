#!/usr/bin/env python3
"""Check timestamp-policy batch proposals against independent signed fixtures."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_proposal_batch import request
from test_chain_replay_ed25519 import KEYS, block_hash, record, root


def generate():
    parent = bytes(range(32))
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, parent, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    first = record(1, 101, 123, parent, r1, 0, 1, 0, 25)
    normal = first + record(2, 102, 456, h1, r2, 1, 2, 0, 10)
    jump_records = first + record(2, 103, 456, h1, r2, 1, 2, 0, 10)
    requests = request(101, 123, 0, 1, 0, 25) + request(102, 456, 1, 2, 0, 10)
    return f"""
fn rejected(b: &Vec<u64>, n: &Vec<u64>, parent: &[u32; 8], target: &[u32; 8],
    registry: &Vec<u8>, requests: &Vec<u8>, attempts: usize, ceiling: u64, step: u64) -> bool {{
    match native_chain::chain_propose_batch_ed25519_time_policy(b, n, 77, 0, 100,
            parent, target, registry, requests, attempts, ceiling, step) {{
        Some(_) => false, None => true,
    }}
}}

fn main() -> i32 {{
    {vec("requests", [str(v)+"u8" for v in requests], "u8")}
    {vec("normal", [str(v)+"u8" for v in normal], "u8")}
    {vec("jump_records", [str(v)+"u8" for v in jump_records], "u8")}
    {vec("registry", [str(v)+"u8" for v in b"".join(KEYS)], "u8")}
    {vec("b", ["100u64", "0u64", "0u64"], "u64")}
    {vec("n", ["0u64", "0u64", "0u64"], "u64")}
    let parent: [u32; 8] = {words(parent)};
    let target: [u32; 8] = [4294967295u32; 8];
    let mut supply_head: [u32; 8] = {words(parent)};
    let mut supply_b: Vec<u64> = Vec::new(); supply_b.push(100); supply_b.push(0); supply_b.push(0);
    let mut supply_n: Vec<u64> = Vec::new(); supply_n.push(0); supply_n.push(0); supply_n.push(0);
    match native_chain::chain_propose_batch_ed25519_supply_policy(&b, &n, 77, 0, 100,
            &parent, &target, &registry, &requests, 1, 100, 102, 1) {{
        Some(proposals) => {{
            if proposals.len() != 432 {{ return 16; }}
            let mut i: usize = 0;
            while i < 432 {{ if proposals[i] != normal[i] {{ return 17; }} i = i + 1; }}
            match native_chain::chain_replay_ed25519_time_policy(&mut supply_b, &mut supply_n,
                    &mut supply_head, 77, 0, 100, &target, &registry, &proposals, 102, 1) {{
                Some(meta) => {{ if meta[0] != 2 || meta[1] != 102 || supply_b[0] != 75 ||
                    supply_b[1] != 15 || supply_b[2] != 10 {{ return 18; }} }},
                None => {{ return 19; }},
            }}
        }},
        None => {{ return 20; }},
    }}
    match native_chain::chain_propose_batch_ed25519_supply_policy(&b, &n, 77, 0, 100,
            &parent, &target, &registry, &requests, 1, 99, 102, 1) {{
        Some(_) => {{ return 21; }}, None => {{}},
    }}
    // A total above u64::MAX must fail even when wrapping would match 0.
    let mut overflow_b: Vec<u64> = Vec::new();
    overflow_b.push(18446744073709551615u64); overflow_b.push(1); overflow_b.push(0);
    match native_chain::chain_propose_batch_ed25519_supply_policy(&overflow_b, &n, 77, 0, 100,
            &parent, &target, &registry, &requests, 1, 0, 102, 1) {{
        Some(_) => {{ return 22; }}, None => {{}},
    }}
    match native_chain::chain_propose_batch_ed25519_time_policy(&overflow_b, &n, 77, 0, 100,
            &parent, &target, &registry, &requests, 1, 102, 1) {{
        Some(_) => {{}}, None => {{ return 23; }},
    }}
    if overflow_b[0] != 18446744073709551615u64 || overflow_b[1] != 1 {{ return 24; }}
    match native_chain::chain_propose_batch_ed25519_time_policy(&b, &n, 77, 0, 100,
            &parent, &target, &registry, &requests, 1, 102, 1) {{
        Some(proposals) => {{
            if proposals.len() != 432 {{ return 1; }}
            let mut i: usize = 0;
            while i < 432 {{ if proposals[i] != normal[i] {{ return 2; }} i = i + 1; }}
        }},
        None => {{ return 3; }},
    }}
    if !rejected(&b, &n, &parent, &target, &registry, &requests, 1, 101, 1) ||
       !rejected(&b, &n, &parent, &target, &registry, &requests, 1, 102, 0) ||
       !rejected(&b, &n, &parent, &target, &registry, &requests, 4097, 102, 1) {{ return 4; }}
    requests[151] = 103u8;
    if !rejected(&b, &n, &parent, &target, &registry, &requests, 1, 103, 1) {{ return 5; }}
    // Legacy construction accepts the jump. A step of two also permits it.
    match native_chain::chain_propose_batch_ed25519(&b, &n, 77, 0, 100, &parent, &target,
            &registry, &requests, 1) {{
        Some(_) => {{}}, None => {{ return 6; }},
    }}
    match native_chain::chain_propose_batch_ed25519_time_policy(&b, &n, 77, 0, 100,
            &parent, &target, &registry, &requests, 1, 103, 2) {{
        Some(proposals) => {{
            if proposals.len() != 432 {{ return 7; }}
            let mut i: usize = 0;
            while i < 432 {{ if proposals[i] != jump_records[i] {{ return 8; }} i = i + 1; }}
            let mut rb: Vec<u64> = Vec::new(); rb.push(100); rb.push(0); rb.push(0);
            let mut rn: Vec<u64> = Vec::new(); rn.push(0); rn.push(0); rn.push(0);
            let mut head: [u32; 8] = {words(parent)};
            match native_chain::chain_replay_ed25519_time_policy(&mut rb, &mut rn, &mut head,
                    77, 0, 100, &target, &registry, &proposals, 103, 2) {{
                Some(meta) => {{ if meta[0] != 2 || meta[1] != 103 {{ return 9; }} }},
                None => {{ return 10; }},
            }}
        }},
        None => {{ return 11; }},
    }}
    requests[151] = 102u8;
    requests[224] = requests[224] ^ 1u8;
    if !rejected(&b, &n, &parent, &target, &registry, &requests, 1, 102, 1) {{ return 12; }}
    let mut single: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < 144 {{ single.push(requests[i]); i = i + 1; }}
    i = 0;
    while i < 8 {{ single[i] = 255u8; i = i + 1; }}
    if !rejected(&b, &n, &parent, &target, &registry, &single, 1,
            18446744073709551615u64, 18446744073709551615u64) {{ return 13; }}
    single.push(0u8);
    if !rejected(&b, &n, &parent, &target, &registry, &single, 1, 102, 1) {{ return 14; }}
    if b.len() != 3 || n.len() != 3 || b[0] != 100 || b[1] != 0 || b[2] != 0 ||
       n[0] != 0 || n[1] != 0 || n[2] != 0 {{ return 15; }}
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
            raise SystemExit(f"Policy proposal check failed: {result.returncode}")
    print("Policy-bound batch proposal checks passed")


if __name__ == "__main__":
    main()
