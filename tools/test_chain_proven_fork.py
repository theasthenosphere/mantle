#!/usr/bin/env python3
"""Verify ancestry-proven fork adoption against independent signed fixtures."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import block_hash, record, root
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
    forged_time = snapshot(1, 102, current_head, [75, 25, 0], [1, 0, 0], registry)
    changed_registry = bytes([registry[0] ^ 1]) + registry[1:]
    forged_registry = snapshot(1, 101, current_head, [75, 25, 0], [1, 0, 0], changed_registry)
    # Only the work nonce differs. The transfer signature is unchanged.
    current_record = candidate[:16] + (124).to_bytes(8, "big") + candidate[24:216]
    final = snapshot(2, 102, final_head, final_balances, [1, 1, 0], registry)
    # Two independently hashed, signed branches at equal height. Work nonces
    # are outside the transfer signatures. Lexicographic digest order decides.
    r2 = root([75, 15, 10], [1, 1, 0])
    branches = []
    for nonce in (123, 124):
        h1 = block_hash(1, 101, nonce, parent, r1)
        h2 = block_hash(2, 102, 456, h1, r2)
        wire = (record(1, 101, nonce, parent, r1, 0, 1, 0, 25)
                + record(2, 102, 456, h1, r2, 1, 2, 0, 10))
        branches.append((h2, wire, snapshot(2, 102, h2, [75, 15, 10], [1, 1, 0], registry)))
    winner, loser = sorted(branches, key=lambda branch: branch[0])
    return f"""
fn same(a: &Vec<u8>, b: &Vec<u8>) -> bool {{
    if a.len() != b.len() {{ return false; }}
    let mut i: usize = 0;
    while i < a.len() {{ if a[i] != b[i] {{ return false; }} i = i + 1; }}
    true
}}

// The original composition serves as a differential reference. The fixture
// bytes and expected snapshots below are independently hashed and signed.
fn reference(a: &Vec<u8>, ad: &[u32; 8], c: &Vec<u8>, cd: &[u32; 8],
    cr: &Vec<u8>, fr: &Vec<u8>, supply: u64, ceiling: u64, step: u64,
    target: &[u32; 8]) -> Option<Vec<u8>> {{
    if step == 0 || fr.len() < 216 || fr.len() > 216 * 64 || fr.len() % 216 != 0 {{ return None; }}
    if native_ledger::ledger_equal(ad, cd) {{
        if cr.len() != 0 {{ return None; }}
    }} else {{
        if cr.len() < 216 || cr.len() > 216 * 64 || cr.len() % 216 != 0 {{ return None; }}
        if !native_chain::chain_verify_snapshot_range_supply_policy_ed25519(
            a, ad, cd, 77, target, cr, supply, ceiling, step) {{ return None; }}
    }}
    native_chain::chain_snapshot_adopt_fork_anchored_supply_policy_ed25519(
        a, ad, c, cd, 77, target, fr, supply, ceiling, step)
}}

fn run(a: &Vec<u8>, ad: &[u32; 8], c: &Vec<u8>, cd: &[u32; 8],
    cr: &Vec<u8>, fr: &Vec<u8>, supply: u64, ceiling: u64, step: u64,
    target: &[u32; 8], expected: &Vec<u8>, accept: bool) -> bool {{
    let original = reference(a, ad, c, cd, cr, fr, supply, ceiling, step, target);
    match native_chain::chain_snapshot_adopt_fork_proven_supply_policy_ed25519(
        a, ad, c, cd, 77, target, cr, fr, supply, ceiling, step) {{
        Some(result) => {{
            match original {{
                Some(old) => {{ if !same(&result, &old) {{ return false; }} }},
                None => {{ return false; }},
            }}
            if !accept || result.len() != expected.len() {{ return false; }}
            let mut i: usize = 0;
            while i < result.len() {{
                if result[i] != expected[i] {{ return false; }}
                i = i + 1;
            }}
            true
        }},
        None => {{
            match original {{ Some(_) => false, None => !accept }}
        }},
    }}
}}

fn bounded(a: &Vec<u8>, ad: &[u32; 8], c: &Vec<u8>, cd: &[u32; 8],
    cr: &Vec<u8>, fr: &Vec<u8>, target: &[u32; 8], depth: u64,
    expected: &Vec<u8>, accept: bool) -> bool {{
    match native_chain::chain_snapshot_adopt_fork_depth_limited_ed25519(
        a, ad, c, cd, 77, target, cr, fr, 100, 102, 1, depth) {{
        Some(result) => accept && same(&result, expected),
        None => !accept,
    }}
}}

fn finalized(a: &Vec<u8>, ad: &[u32; 8], c: &Vec<u8>, cd: &[u32; 8],
    cr: &Vec<u8>, fr: &Vec<u8>, target: &[u32; 8], depth: u64, floor: u64,
    expected: &Vec<u8>, accept: bool) -> bool {{
    match native_chain::chain_snapshot_adopt_fork_finality_limited_ed25519(
        a, ad, c, cd, 77, target, cr, fr, 100, 102, 1, depth, floor) {{
        Some(result) => accept && same(&result, expected),
        None => !accept,
    }}
}}

fn main() -> i32 {{
    {vec("a", [str(v)+"u8" for v in ancestor], "u8")}
    {vec("c", [str(v)+"u8" for v in current], "u8")}
    {vec("forged_time", [str(v)+"u8" for v in forged_time], "u8")}
    {vec("forged_registry", [str(v)+"u8" for v in forged_registry], "u8")}
    {vec("cr", [str(v)+"u8" for v in current_record], "u8")}
    {vec("fr", [str(v)+"u8" for v in candidate], "u8")}
    {vec("expected", [str(v)+"u8" for v in final], "u8")}
    {vec("winning", [str(v)+"u8" for v in winner[1]], "u8")}
    {vec("winning_tip", [str(v)+"u8" for v in winner[2]], "u8")}
    {vec("losing", [str(v)+"u8" for v in loser[1]], "u8")}
    {vec("losing_tip", [str(v)+"u8" for v in loser[2]], "u8")}
    let winning_digest: [u32; 8] = {words(digest(winner[2]))};
    let losing_digest: [u32; 8] = {words(digest(loser[2]))};
    let ad: [u32; 8] = {words(digest(ancestor))};
    let cd: [u32; 8] = {words(digest(current))};
    let td: [u32; 8] = {words(digest(forged_time))};
    let rd: [u32; 8] = {words(digest(forged_registry))};
    let wrong: [u32; 8] = [0u32; 8];
    let target: [u32; 8] = [4294967295u32; 8];
    let empty: Vec<u8> = Vec::new();
    // A finalized floor independently constrains the authenticated ancestor.
    if !finalized(&a, &ad, &c, &cd, &cr, &fr, &target, 1, 0, &expected, true) ||
       !finalized(&a, &ad, &c, &cd, &cr, &fr, &target, 1, 1, &expected, false) ||
       !finalized(&a, &ad, &a, &ad, &empty, &fr, &target, 0, 0, &expected, true) ||
       !finalized(&a, &ad, &a, &ad, &empty, &fr, &target, 0, 1, &expected, false) {{
        return 13;
    }}
    // Inclusive rollback limits apply to the authenticated current tip.
    if !bounded(&a, &ad, &c, &cd, &cr, &fr, &target, 0, &expected, false) ||
       !bounded(&a, &ad, &c, &cd, &cr, &fr, &target, 1, &expected, true) ||
       !bounded(&a, &ad, &a, &ad, &empty, &fr, &target, 0, &expected, true) ||
       !bounded(&a, &ad, &losing_tip, &losing_digest, &losing, &winning, &target, 1,
                &winning_tip, false) ||
       !bounded(&a, &ad, &losing_tip, &losing_digest, &losing, &winning, &target, 2,
                &winning_tip, true) {{ return 12; }}
    // Divergent signed branches share the authenticated ancestor.
    if !run(&a, &ad, &c, &cd, &cr, &fr, 100, 102, 1, &target, &expected, true) {{ return 1; }}
    // The identical ancestor/current case needs no current-branch proof.
    if !run(&a, &ad, &a, &ad, &empty, &fr, 100, 102, 1, &target, &expected, true) {{ return 2; }}
    // Even an authenticated digest must match the signed replay exactly.
    if !run(&a, &ad, &forged_time, &td, &cr, &fr, 100, 102, 1, &target, &expected, false) ||
       !run(&a, &ad, &forged_registry, &rd, &cr, &fr, 100, 102, 1, &target, &expected, false) ||
       !run(&a, &ad, &c, &ad, &empty, &fr, 100, 102, 1, &target, &expected, false) {{ return 10; }}
    if !run(&a, &ad, &losing_tip, &losing_digest, &losing, &winning, 100, 102, 1,
            &target, &winning_tip, true) ||
       !run(&a, &ad, &winning_tip, &winning_digest, &winning, &losing, 100, 102, 1,
            &target, &losing_tip, false) {{ return 8; }}
    // A truncated proof and an overlong proof must reject before replay.
    let mut short: Vec<u8> = Vec::new();
    let mut p: usize = 0;
    while p < 431 {{ short.push(losing[p]); p = p + 1; }}
    let mut long: Vec<u8> = Vec::new();
    let mut b: usize = 0;
    while b < 65 {{
        p = 0;
        while p < 216 {{ long.push(losing[p]); p = p + 1; }}
        b = b + 1;
    }}
    if !run(&a, &ad, &losing_tip, &losing_digest, &short, &winning, 100, 102, 1,
            &target, &winning_tip, false) ||
       !run(&a, &ad, &losing_tip, &losing_digest, &long, &winning, 100, 102, 1,
            &target, &winning_tip, false) {{ return 9; }}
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
