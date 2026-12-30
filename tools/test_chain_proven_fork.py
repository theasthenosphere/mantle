#!/usr/bin/env python3
"""Verify ancestry-proven fork adoption against independent signed fixtures."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import block_hash, root
from test_chain_snapshot_range import digest, snapshot
from test_chain_snapshot_supply import fixture
from test_chain_replay_ed25519 import KEYS


def generate():
    ancestor, candidate, final_head, final_balances = fixture([100, 0, 0])
    parent = bytes(range(32))
    registry = b"".join(KEYS)
    r1 = root([75, 25, 0], [1, 0, 0])
    current_head = block_hash(1, 101, 124, parent, r1)
    current = snapshot(1, 101, current_head, [75, 25, 0], [1, 0, 0], registry)
    # Only the work nonce differs. The transfer signature is unchanged.
    current_record = candidate[:16] + (124).to_bytes(8, "big") + candidate[24:216]
    final = snapshot(2, 102, final_head, final_balances, [1, 1, 0], registry)
    return f"""
fn run(a: &Vec<u8>, ad: &[u32; 8], c: &Vec<u8>, cd: &[u32; 8],
    cr: &Vec<u8>, fr: &Vec<u8>, supply: u64, ceiling: u64, step: u64,
    target: &[u32; 8], expected: &Vec<u8>, accept: bool) -> bool {{
    match native_chain::chain_snapshot_adopt_fork_proven_supply_policy_ed25519(
        a, ad, c, cd, 77, target, cr, fr, supply, ceiling, step) {{
        Some(result) => {{
            if !accept || result.len() != expected.len() {{ return false; }}
            let mut i: usize = 0;
            while i < result.len() {{
                if result[i] != expected[i] {{ return false; }}
                i = i + 1;
            }}
            true
        }},
        None => !accept,
    }}
}}

fn main() -> i32 {{
    {vec("a", [str(v)+"u8" for v in ancestor], "u8")}
    {vec("c", [str(v)+"u8" for v in current], "u8")}
    {vec("cr", [str(v)+"u8" for v in current_record], "u8")}
    {vec("fr", [str(v)+"u8" for v in candidate], "u8")}
    {vec("expected", [str(v)+"u8" for v in final], "u8")}
    let ad: [u32; 8] = {words(digest(ancestor))};
    let cd: [u32; 8] = {words(digest(current))};
    let wrong: [u32; 8] = [0u32; 8];
    let target: [u32; 8] = [4294967295u32; 8];
    let empty: Vec<u8> = Vec::new();
    // Divergent signed branches share the authenticated ancestor.
    if !run(&a, &ad, &c, &cd, &cr, &fr, 100, 102, 1, &target, &expected, true) {{ return 1; }}
    // The identical ancestor/current case needs no current-branch proof.
    if !run(&a, &ad, &a, &ad, &empty, &fr, 100, 102, 1, &target, &expected, true) {{ return 2; }}
    if !run(&a, &ad, &c, &cd, &empty, &fr, 100, 102, 1, &target, &expected, false) ||
       !run(&a, &ad, &a, &ad, &cr, &fr, 100, 102, 1, &target, &expected, false) ||
       !run(&a, &wrong, &c, &cd, &cr, &fr, 100, 102, 1, &target, &expected, false) ||
       !run(&a, &ad, &c, &wrong, &cr, &fr, 100, 102, 1, &target, &expected, false) ||
       !run(&a, &ad, &c, &cd, &cr, &fr, 99, 102, 1, &target, &expected, false) ||
       !run(&a, &ad, &c, &cd, &cr, &fr, 100, 101, 1, &target, &expected, false) ||
       !run(&a, &ad, &c, &cd, &cr, &fr, 100, 102, 0, &target, &expected, false) ||
       !run(&a, &ad, &c, &cd, &cr, &fr, 100, 102, 1, &wrong, &expected, false) {{ return 3; }}
    // A valid proof for the candidate branch cannot prove the divergent tip.
    if !run(&a, &ad, &c, &cd, &fr, &fr, 100, 102, 1, &target, &expected, false) {{ return 4; }}
    cr[152] = cr[152] ^ 1u8;
    if !run(&a, &ad, &c, &cd, &cr, &fr, 100, 102, 1, &target, &expected, false) {{ return 5; }}
    cr[152] = cr[152] ^ 1u8;
    fr[368] = fr[368] ^ 1u8;
    if !run(&a, &ad, &c, &cd, &cr, &fr, 100, 102, 1, &target, &expected, false) {{ return 6; }}
    fr[368] = fr[368] ^ 1u8;
    c[0] = c[0] ^ 1u8;
    if !run(&a, &ad, &c, &cd, &cr, &fr, 100, 102, 1, &target, &expected, false) {{ return 7; }}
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
            raise SystemExit(f"Proven fork check failed: {result.returncode}")
    print("Proven fork checks passed")


if __name__ == "__main__":
    main()
