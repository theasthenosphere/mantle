#!/usr/bin/env python3
"""Check fixed-supply fork adoption at the checkpoint/current-tip boundary."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import KEYS
from test_chain_snapshot_range import digest
from test_chain_snapshot_supply import fixture


def generate():
    start, records, final_head, final_balances = fixture([100, 0, 0])
    parent = bytes(range(32))
    return f"""
fn check(start: &Vec<u8>, digest: &[u32; 8], records: &Vec<u8>, registry: &Vec<u8>,
    parent: &[u32; 8], final_head: &[u32; 8], mode: u64) -> bool {{
    let mut b: Vec<u64> = Vec::new(); b.push(100); b.push(0); b.push(0);
    let mut n: Vec<u64> = Vec::new(); n.push(0); n.push(0); n.push(0);
    let mut head: [u32; 8] = [0u32; 8];
    let mut i: usize = 0;
    while i < 8 {{ head[i] = parent[i]; i = i + 1; }}
    if mode == 1 {{ head[0] = head[0] ^ 1u32; }}
    if mode == 2 {{ b[0] = 99; b[1] = 1; }}
    if mode == 3 {{ n[2] = 1; }}
    let mut original: [u32; 8] = [0u32; 8];
    i = 0;
    while i < 8 {{ original[i] = head[i]; i = i + 1; }}
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_adopt_fork_supply_policy_ed25519(start, digest,
        77, 0, &target, registry, records, 100, 102, 1, &mut head, &mut b, &mut n) {{
        Some(meta) => {{
            mode == 0 && meta[0] == 2 && meta[1] == 102 &&
            native_ledger::ledger_equal(&head, final_head) &&
            b.len() == 3 && n.len() == 3 && b[0] == {final_balances[0]} &&
            b[1] == {final_balances[1]} && b[2] == {final_balances[2]} &&
            n[0] == 1 && n[1] == 1 && n[2] == 0
        }},
        None => {{
            if mode == 0 || b.len() != 3 || n.len() != 3 ||
               !native_ledger::ledger_equal(&head, &original) {{ return false; }}
            if mode == 2 {{ if b[0] != 99 || b[1] != 1 {{ return false; }} }}
            else {{ if b[0] != 100 || b[1] != 0 {{ return false; }} }}
            b[2] == 0 && n[0] == 0 && n[1] == 0 && n[2] == (if mode == 3 {{ 1u64 }} else {{ 0u64 }})
        }},
    }}
}}

fn main() -> i32 {{
    {vec("start", [str(v)+"u8" for v in start], "u8")}
    {vec("records", [str(v)+"u8" for v in records], "u8")}
    {vec("registry", [str(v)+"u8" for v in b"".join(KEYS)], "u8")}
    let d: [u32; 8] = {words(digest(start))};
    let p: [u32; 8] = {words(parent)};
    let h: [u32; 8] = {words(final_head)};
    if !check(&start, &d, &records, &registry, &p, &h, 0) {{ return 1; }}
    if !check(&start, &d, &records, &registry, &p, &h, 1) {{ return 2; }}
    if !check(&start, &d, &records, &registry, &p, &h, 2) {{ return 3; }}
    if !check(&start, &d, &records, &registry, &p, &h, 3) {{ return 4; }}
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
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Fixed-supply fork anchor checks passed")


if __name__ == "__main__":
    main()
