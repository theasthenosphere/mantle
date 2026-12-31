#!/usr/bin/env python3
"""Check checkpoint-finalized fork adoption with independently signed branches."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_replay_ed25519 import KEYS, block_hash, record, root
from test_chain_snapshot_range import digest, snapshot
from test_native_modules import vec, words


def generate():
    registry = b"".join(KEYS)
    parent = bytes(range(32))
    r1 = root([75, 25, 0], [1, 0, 0])
    r2 = root([75, 15, 10], [1, 1, 0])
    h1 = block_hash(1, 101, 123, parent, r1)
    first = record(1, 101, 123, parent, r1, 0, 1, 0, 25)
    genesis = snapshot(0, 100, parent, [100, 0, 0], [0, 0, 0], registry)
    ancestor = snapshot(1, 101, h1, [75, 25, 0], [1, 0, 0], registry)
    branches = []
    for nonce in (456, 457):
        head = block_hash(2, 102, nonce, h1, r2)
        wire = record(2, 102, nonce, h1, r2, 1, 2, 0, 10)
        tip = snapshot(2, 102, head, [75, 15, 10], [1, 1, 0], registry)
        branches.append((head, wire, tip))
    winner, loser = sorted(branches, key=lambda branch: branch[0])
    fixtures = dict(genesis=genesis, ancestor=ancestor, current=loser[2],
                    expected=winner[2], proof=first, current_wire=loser[1],
                    candidate=winner[1])
    declarations = "\n".join(vec(name, [str(v) + "u8" for v in data], "u8")
                              for name, data in fixtures.items())
    hashes = "\n".join(f"let {name}_hash: [u32; 8] = {words(digest(data))};"
                       for name, data in fixtures.items()
                       if name in ("genesis", "ancestor", "current"))
    return f"""
fn same(a: &Vec<u8>, b: &Vec<u8>) -> bool {{
    if a.len() != b.len() {{ return false; }}
    let mut i: usize = 0;
    while i < a.len() {{ if a[i] != b[i] {{ return false; }} i = i + 1; }}
    true
}}
fn check(f: &Vec<u8>, fh: &[u32; 8], proof: &Vec<u8>, a: &Vec<u8>, ah: &[u32; 8],
    c: &Vec<u8>, ch: &[u32; 8], cw: &Vec<u8>, candidate: &Vec<u8>, supply: u64,
    depth: u64, step: u64, expected: &Vec<u8>, accept: bool) -> bool {{
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_adopt_fork_checkpoint_finalized_ed25519(
        f, fh, proof, a, ah, c, ch, 77, &target, cw, candidate, supply, 102, step, depth) {{
        Some(result) => accept && same(&result, expected),
        None => !accept,
    }}
}}
fn main() -> i32 {{
    {declarations}
    {hashes}
    let empty: Vec<u8> = Vec::new();
    let wrong: [u32; 8] = [0u32; 8];
    // A signed finalized-to-ancestor prefix and an independently signed fork.
    if !check(&genesis, &genesis_hash, &proof, &ancestor, &ancestor_hash, &current,
        &current_hash, &current_wire, &candidate, 100, 1, 1, &expected, true) {{ return 1; }}
    // Finalized equals ancestor: only an empty prefix is valid.
    if !check(&ancestor, &ancestor_hash, &empty, &ancestor, &ancestor_hash, &current,
        &current_hash, &current_wire, &candidate, 100, 1, 1, &expected, true) ||
       !check(&ancestor, &ancestor_hash, &proof, &ancestor, &ancestor_hash, &current,
        &current_hash, &current_wire, &candidate, 100, 1, 1, &expected, false) {{ return 2; }}
    // A different authenticated snapshot at a later height cannot be the floor.
    if !check(&current, &current_hash, &empty, &ancestor, &ancestor_hash, &current,
        &current_hash, &current_wire, &candidate, 100, 1, 1, &expected, false) ||
       !check(&genesis, &genesis_hash, &empty, &ancestor, &ancestor_hash, &current,
        &current_hash, &current_wire, &candidate, 100, 1, 1, &expected, false) {{ return 3; }}
    if !check(&genesis, &wrong, &proof, &ancestor, &ancestor_hash, &current,
        &current_hash, &current_wire, &candidate, 100, 1, 1, &expected, false) ||
       !check(&genesis, &genesis_hash, &proof, &ancestor, &ancestor_hash, &current,
        &current_hash, &current_wire, &candidate, 99, 1, 1, &expected, false) ||
       !check(&genesis, &genesis_hash, &proof, &ancestor, &ancestor_hash, &current,
        &current_hash, &current_wire, &candidate, 100, 0, 1, &expected, false) ||
       !check(&genesis, &genesis_hash, &proof, &ancestor, &ancestor_hash, &current,
        &current_hash, &current_wire, &candidate, 100, 1, 0, &expected, false) {{ return 4; }}
    // Every byte of the signed prefix must be authenticated by replay.
    let mut i: usize = 0;
    while i < proof.len() {{
        let saved = proof[i]; proof[i] = saved ^ 128u8;
        if !check(&genesis, &genesis_hash, &proof, &ancestor, &ancestor_hash, &current,
            &current_hash, &current_wire, &candidate, 100, 1, 1, &expected, false) {{ return 5; }}
        proof[i] = saved; i = i + 1;
    }}
    let mut oversized: Vec<u8> = Vec::new();
    i = 0;
    while i < 65 * 216 {{ oversized.push(0u8); i = i + 1; }}
    if !check(&genesis, &genesis_hash, &oversized, &ancestor, &ancestor_hash, &current,
        &current_hash, &current_wire, &candidate, 100, 1, 1, &expected, false) {{ return 6; }}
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
        subprocess.run([str(binary)], check=True, timeout=180)
    print("Checkpoint-finalized fork checks passed")


if __name__ == "__main__":
    main()
