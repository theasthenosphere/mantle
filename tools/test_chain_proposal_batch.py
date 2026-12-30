#!/usr/bin/env python3
"""Check atomic batch proposal construction against independent wire fixtures."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import KEYS, SIGS, block_hash, record, root


def request(timestamp, work_start, sender, recipient, nonce, amount):
    return (struct.pack(">6Q", timestamp, work_start, sender, recipient, nonce, amount)
            + KEYS[sender] + SIGS[sender])


def generate():
    parent = bytes(range(32))
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, parent, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    h2 = block_hash(2, 102, 456, h1, r2)
    requests = request(101, 123, 0, 1, 0, 25) + request(102, 456, 1, 2, 0, 10)
    expected = (record(1, 101, 123, parent, r1, 0, 1, 0, 25)
                + record(2, 102, 456, h1, r2, 1, 2, 0, 10))
    assert len(requests) == 288 and len(expected) == 432
    return f"""
fn rejected(b: &Vec<u64>, n: &Vec<u64>, parent: &[u32; 8], target: &[u32; 8],
            registry: &Vec<u8>, requests: &Vec<u8>, attempts: usize) -> bool {{
    match native_chain::chain_propose_batch_ed25519(b, n, 77, 0, 100, parent, target,
            registry, requests, attempts) {{
        Some(_) => false, None => true,
    }}
}}

fn main() -> i32 {{
    {vec("requests", [str(v)+"u8" for v in requests], "u8")}
    {vec("expected", [str(v)+"u8" for v in expected], "u8")}
    {vec("registry", [str(v)+"u8" for v in b"".join(KEYS)], "u8")}
    {vec("b", ["100u64", "0u64", "0u64"], "u64")}
    {vec("n", ["0u64", "0u64", "0u64"], "u64")}
    let parent: [u32; 8] = {words(parent)};
    let expected_head: [u32; 8] = {words(h2)};
    let target: [u32; 8] = [4294967295u32; 8];
    let zero: [u32; 8] = [0u32; 8];
    match native_chain::chain_propose_batch_ed25519(&b, &n, 77, 0, 100, &parent, &target,
            &registry, &requests, 1) {{
        Some(records) => {{
            if records.len() != 432 {{ return 1; }}
            let mut i: usize = 0;
            while i < 432 {{ if records[i] != expected[i] {{ return 2; }} i = i + 1; }}
            let mut rb: Vec<u64> = Vec::new(); rb.push(100); rb.push(0); rb.push(0);
            let mut rn: Vec<u64> = Vec::new(); rn.push(0); rn.push(0); rn.push(0);
            let mut head: [u32; 8] = {words(parent)};
            match native_chain::chain_replay_ed25519(&mut rb, &mut rn, &mut head, 77, 0, 100,
                    &target, &registry, &records) {{
                Some(meta) => {{ if meta[0] != 2 || meta[1] != 102 {{ return 3; }} }},
                None => {{ return 4; }},
            }}
            if rb[0] != 75 || rb[1] != 15 || rb[2] != 10 || rn[0] != 1 || rn[1] != 1 ||
               rn[2] != 0 || !native_ledger::ledger_equal(&head, &expected_head) {{ return 5; }}
        }},
        None => {{ return 6; }},
    }}
    if !rejected(&b, &n, &parent, &target, &registry, &requests, 0) ||
       !rejected(&b, &n, &parent, &target, &registry, &requests, 4097) ||
       !rejected(&b, &n, &parent, &zero, &registry, &requests, 1) {{ return 7; }}
    let mut positions: Vec<usize> = Vec::new();
    positions.push(151); positions.push(160); positions.push(168); positions.push(176);
    positions.push(184); positions.push(192); positions.push(224);
    let mut i: usize = 0;
    while i < positions.len() {{
        let p = positions[i];
        let original = requests[p];
        requests[p] = original ^ 1u8;
        if p == 151 {{ requests[p] = 101u8; }}
        if !rejected(&b, &n, &parent, &target, &registry, &requests, 1) {{ return 8; }}
        requests[p] = original; i = i + 1;
    }}
    let mut truncated: Vec<u8> = Vec::new();
    i = 0;
    while i < 287 {{ truncated.push(requests[i]); i = i + 1; }}
    if !rejected(&b, &n, &parent, &target, &registry, &truncated, 1) {{ return 9; }}
    let mut oversized: Vec<u8> = Vec::new();
    let mut count: usize = 0;
    while count < 65 {{
        i = 0;
        while i < 144 {{ oversized.push(requests[i]); i = i + 1; }}
        count = count + 1;
    }}
    if !rejected(&b, &n, &parent, &target, &registry, &oversized, 1) {{ return 10; }}
    if b.len() != 3 || n.len() != 3 || b[0] != 100 || b[1] != 0 || b[2] != 0 ||
       n[0] != 0 || n[1] != 0 || n[2] != 0 {{ return 11; }}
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
            raise SystemExit(f"Batch proposal failed: {result.returncode}")
    print("Batch proposal checks passed")


if __name__ == "__main__":
    main()
