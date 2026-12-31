#!/usr/bin/env python3
"""Exercise certified fork adoption with independently signed snapshots and blocks."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_finality_certificate import (
    declarations, key, set_digest, sign, vote,
)
from test_chain_replay_ed25519 import KEYS, block_hash, record, root
from test_chain_snapshot_range import digest, snapshot
from test_native_modules import words


def fixtures():
    registry = b"".join(KEYS)
    parent = bytes(range(32))
    first_root = root([75, 25, 0], [1, 0, 0])
    first_head = block_hash(1, 101, 123, parent, first_root)
    first = record(1, 101, 123, parent, first_root, 0, 1, 0, 25)
    finalized = snapshot(0, 100, parent, [100, 0, 0], [0, 0, 0], registry)
    other_finalized = snapshot(0, 100, parent, [99, 1, 0], [0, 0, 0], registry)
    ancestor = snapshot(1, 101, first_head, [75, 25, 0], [1, 0, 0], registry)
    other_ancestor = snapshot(1, 101, first_head, [74, 26, 0], [1, 0, 0], registry)
    second_root = root([75, 15, 10], [1, 1, 0])
    branches = []
    for nonce in (456, 457):
        head = block_hash(2, 102, nonce, first_head, second_root)
        wire = record(2, 102, nonce, first_head, second_root, 1, 2, 0, 10)
        tip = snapshot(2, 102, head, [75, 15, 10], [1, 1, 0], registry)
        branches.append((head, wire, tip))
    winner, loser = sorted(branches, key=lambda b: b[0])
    validators = sorted((key(bytes([n])*32), bytes([n])*32) for n in (1, 2, 3, 4))
    validator_keys = [pub for pub, _ in validators]
    vd = set_digest(77, validator_keys)

    def cert(snapshot_hash, height=0, chain=77):
        message = vote(chain, height, snapshot_hash, vd)
        return b"".join(bytes([i]) + sign(validators[i][1], message) for i in range(3))

    return dict(finalized=finalized, other_finalized=other_finalized,
                ancestor=ancestor, other_ancestor=other_ancestor, current=loser[2],
                expected=winner[2], finalized_wire=first, current_wire=loser[1],
                candidate=winner[1], validators=b"".join(validator_keys),
                certificate=cert(digest(finalized)), other_certificate=cert(digest(other_finalized)),
                wrong_height_certificate=cert(digest(finalized), height=1)), vd


def generate():
    f, vd = fixtures()
    helpers = "\n".join(declarations(n, d) for n, d in f.items())
    hashes = "\n".join(f"let {n}_hash: [u32; 8] = {words(digest(f[n]))};"
                       for n in ("finalized", "other_finalized", "ancestor", "other_ancestor", "current"))
    return f"""
fn append_word(out: &mut Vec<u8>, word: u64) {{
    let mut i: usize = 0;
    while i < 8 {{ out.push(((word >> (8*i)) & 255) as u8); i = i+1; }}
}}
fn same(a: &Vec<u8>, b: &Vec<u8>) -> bool {{
    if a.len() != b.len() {{ return false; }}
    let mut i: usize = 0;
    while i < a.len() {{ if a[i] != b[i] {{ return false; }} i = i+1; }}
    true
}}
{helpers}
fn adopt(f: &Vec<u8>, fh: &[u32; 8], keys: &Vec<u8>, kh: &[u32; 8], cert: &Vec<u8>,
    fw: &Vec<u8>, a: &Vec<u8>, ah: &[u32; 8], c: &Vec<u8>, ch: &[u32; 8],
    cw: &Vec<u8>, candidate: &Vec<u8>, supply: u64, ceiling: u64, depth: u64,
    expected: &Vec<u8>, accept: bool) -> bool {{
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_adopt_fork_certified_ed25519(
        f, fh, keys, kh, cert, fw, a, ah, c, ch, 77, &target, cw, candidate,
        supply, ceiling, 1, depth) {{
        Some(result) => accept && same(&result, expected),
        None => !accept,
    }}
}}
fn main() -> i32 {{
    let finalized = make_finalized(); let other_finalized = make_other_finalized();
    let ancestor = make_ancestor(); let other_ancestor = make_other_ancestor();
    let current = make_current(); let expected = make_expected();
    let mut fw = make_finalized_wire(); let mut cw = make_current_wire();
    let mut candidate = make_candidate(); let keys = make_validators();
    let cert = make_certificate(); let wrong_cert = make_other_certificate();
    let wrong_height = make_wrong_height_certificate();
    {hashes}
    let vd: [u32; 8] = {words(vd)};
    let wrong: [u32; 8] = [0u32; 8];
    // The certificate authenticates the exact finalized snapshot, and all
    // three signed paths must connect before the preferred result is returned.
    if !adopt(&finalized, &finalized_hash, &keys, &vd, &cert, &fw, &ancestor,
        &ancestor_hash, &current, &current_hash, &cw, &candidate, 100, 102, 1,
        &expected, true) {{ return 1; }}
    // The alternate certificate is genuinely valid for its own snapshot.
    // Its snapshot still cannot anchor the supplied ancestry proof.
    if !native_chain::chain_snapshot_finality_certificate_valid(
        &other_finalized, &other_finalized_hash, 77, &keys, &vd, &wrong_cert) {{ return 5; }}
    if !adopt(&other_finalized, &other_finalized_hash, &keys, &vd, &wrong_cert, &fw,
        &ancestor, &ancestor_hash, &current, &current_hash, &cw, &candidate,
        100, 102, 1, &expected, false) ||
       !adopt(&finalized, &finalized_hash, &keys, &vd, &wrong_cert, &fw, &ancestor,
        &ancestor_hash, &current, &current_hash, &cw, &candidate, 100, 102, 1,
        &expected, false) ||
       !adopt(&finalized, &finalized_hash, &keys, &vd, &wrong_height, &fw, &ancestor,
        &ancestor_hash, &current, &current_hash, &cw, &candidate, 100, 102, 1,
        &expected, false) {{ return 2; }}
    if !adopt(&finalized, &finalized_hash, &keys, &wrong, &cert, &fw, &ancestor,
        &ancestor_hash, &current, &current_hash, &cw, &candidate, 100, 102, 1,
        &expected, false) ||
       !adopt(&finalized, &finalized_hash, &keys, &vd, &cert, &fw, &other_ancestor,
        &other_ancestor_hash, &current, &current_hash, &cw, &candidate, 100, 102, 1,
        &expected, false) ||
       !adopt(&finalized, &finalized_hash, &keys, &vd, &cert, &fw, &ancestor,
        &ancestor_hash, &current, &current_hash, &cw, &candidate, 99, 102, 1,
        &expected, false) ||
       !adopt(&finalized, &finalized_hash, &keys, &vd, &cert, &fw, &ancestor,
        &ancestor_hash, &current, &current_hash, &cw, &candidate, 100, 101, 1,
        &expected, false) ||
       !adopt(&finalized, &finalized_hash, &keys, &vd, &cert, &fw, &ancestor,
        &ancestor_hash, &current, &current_hash, &cw, &candidate, 100, 102, 0,
        &expected, false) {{ return 3; }}
    // A valid certificate cannot bypass either intervening signed path.
    fw[152] = fw[152] ^ 1u8;
    if !adopt(&finalized, &finalized_hash, &keys, &vd, &cert, &fw, &ancestor,
        &ancestor_hash, &current, &current_hash, &cw, &candidate, 100, 102, 1,
        &expected, false) {{ return 6; }}
    fw[152] = fw[152] ^ 1u8;
    cw[152] = cw[152] ^ 1u8;
    if !adopt(&finalized, &finalized_hash, &keys, &vd, &cert, &fw, &ancestor,
        &ancestor_hash, &current, &current_hash, &cw, &candidate, 100, 102, 1,
        &expected, false) {{ return 7; }}
    cw[152] = cw[152] ^ 1u8;
    // A valid certificate cannot authorize a corrupted candidate signature.
    candidate[152] = candidate[152] ^ 1u8;
    if !adopt(&finalized, &finalized_hash, &keys, &vd, &cert, &fw, &ancestor,
        &ancestor_hash, &current, &current_hash, &cw, &candidate, 100, 102, 1,
        &expected, false) {{ return 4; }}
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
    print("Certified fork adoption checks passed")


if __name__ == "__main__":
    main()
