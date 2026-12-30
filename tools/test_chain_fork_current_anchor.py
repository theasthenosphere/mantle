#!/usr/bin/env python3
"""Check current-height fork anchors across checkpoint and snapshot APIs."""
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
    snapshot, records, final_head, _ = fixture([100, 0, 0])
    checkpoint = snapshot[21:-96]
    parent = bytes(range(32))
    return f"""
fn check(cp: &Vec<u8>, cd: &[u32; 8], snap: &Vec<u8>, sd: &[u32; 8],
    registry: &Vec<u8>, records: &Vec<u8>, parent: &[u32; 8], final_head: &[u32; 8],
    api: u64, mode: u64) -> bool {{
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
    let result = if api == 0 {{
        native_chain::chain_adopt_fork_ed25519(cp, cd, 77, 0, &target, registry,
            records, &mut head, &mut b, &mut n)
    }} else if api == 1 {{
        native_chain::chain_snapshot_adopt_fork_ed25519(snap, sd, 77, 0, &target,
            registry, records, &mut head, &mut b, &mut n)
    }} else {{
        native_chain::chain_snapshot_adopt_fork_time_policy_ed25519(snap, sd, 77, 0,
            &target, registry, records, &mut head, &mut b, &mut n, 102, 1)
    }};
    match result {{
        Some(meta) => mode == 0 && meta[0] == 2 && meta[1] == 102 &&
            native_ledger::ledger_equal(&head, final_head) && b.len() == 3 && n.len() == 3 &&
            b[0] == 75 && b[1] == 15 && b[2] == 10 && n[0] == 1 && n[1] == 1 && n[2] == 0,
        None => mode != 0 && native_ledger::ledger_equal(&head, &original) &&
            b.len() == 3 && n.len() == 3 &&
            b[0] == (if mode == 2 {{ 99u64 }} else {{ 100u64 }}) &&
            b[1] == (if mode == 2 {{ 1u64 }} else {{ 0u64 }}) && b[2] == 0 &&
            n[0] == 0 && n[1] == 0 && n[2] == (if mode == 3 {{ 1u64 }} else {{ 0u64 }}),
    }}
}}

fn main() -> i32 {{
    {vec("cp", [str(v)+"u8" for v in checkpoint], "u8")}
    {vec("snap", [str(v)+"u8" for v in snapshot], "u8")}
    {vec("records", [str(v)+"u8" for v in records], "u8")}
    {vec("registry", [str(v)+"u8" for v in b"".join(KEYS)], "u8")}
    let cd: [u32; 8] = {words(digest(checkpoint))};
    let sd: [u32; 8] = {words(digest(snapshot))};
    let parent: [u32; 8] = {words(parent)};
    let final_head: [u32; 8] = {words(final_head)};
    let mut api: u64 = 0;
    while api < 3 {{
        let mut mode: u64 = 0;
        while mode < 4 {{
            if !check(&cp, &cd, &snap, &sd, &registry, &records, &parent, &final_head, api, mode) {{
                return (1 + api * 4 + mode) as i32;
            }}
            mode = mode + 1;
        }}
        api = api + 1;
    }}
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
            raise SystemExit(f"Current anchor check failed: {result.returncode}")
    print("Current-height fork anchor checks passed")


if __name__ == "__main__":
    main()
