#!/usr/bin/env python3
"""Verify finalized ancestry spanning the native replay batch boundary."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_segmented_range import oracle
from test_chain_snapshot_range import digest, snapshot
from test_chain_replay_ed25519 import block_hash, root
from test_native_modules import words

# Independently generated with OpenSSL/cryptography using bytes(range(32))
# as the Ed25519 seed and the transfer payload for nonce 65.
NEXT_SIGNATURE = bytes.fromhex(
    "610bdd14b672f42bb106c32e050577bd99b64be8050f0987f9226bda815113196"
    "527e6ba8edf6c336643fdb58aa97fc90255eec302e938caf0f42d23679d6e09")


def fixtures():
    start, proof, ancestor = oracle()
    import json
    from test_chain_segmented_range import FIXTURE
    keys = [bytes.fromhex(k) for k in json.loads(FIXTURE.read_text())["public_keys"]]
    last = proof[-216:]
    parent = block_hash(65, 165, 0, last[24:56], last[56:88])
    state = root([34, 66], [66, 0])
    candidate = (struct.pack(">QQQ", 66, 166, 0) + parent + state
                 + struct.pack(">QQQQ", 0, 1, 65, 1) + keys[0] + NEXT_SIGNATURE)
    tip = block_hash(66, 166, 0, parent, state)
    expected = snapshot(66, 166, tip, [34, 66], [66, 0], b"".join(keys))
    current_wire = (struct.pack(">QQQ", 66, 166, 1) + candidate[24:])
    current_head = block_hash(66, 166, 1, parent, state)
    assert current_head > tip  # Equal-height tie favors the candidate.
    current = snapshot(66, 166, current_head, [34, 66], [66, 0], b"".join(keys))
    return dict(start=start, proof=proof, ancestor=ancestor, current=current,
                current_wire=current_wire, candidate=candidate, expected=expected)


def declarations(name, data):
    # Small functions keep large proof constants within the seed compiler's
    # function limits. Append little-endian words, then remove padding.
    padded = data + bytes((-len(data)) % 8)
    parts = []
    calls = []
    for offset in range(0, len(padded), 1024):
        part = padded[offset:offset + 1024]
        label = f"{name}_part_{offset}"
        values = struct.unpack("<" + "Q" * (len(part) // 8), part)
        parts.append(f"fn {label}(out: &mut Vec<u8>) {{\n" +
                     "\n".join(f"append_word(out, {v}u64);" for v in values) + "\n}")
        calls.append(f"{label}(&mut padded);")
    parts.append(f"""fn make_{name}() -> Vec<u8> {{
    let mut padded: Vec<u8> = Vec::new();
    {' '.join(calls)}
    let mut out: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < {len(data)} {{ out.push(padded[i]); i = i + 1; }}
    out
}}""")
    return "\n".join(parts)


def generate():
    f = fixtures()
    helpers = "\n".join(declarations(n, d) for n, d in f.items())
    return f"""
fn append_word(out: &mut Vec<u8>, word: u64) {{
    let mut i: usize = 0;
    while i < 8 {{ out.push(((word >> (8 * i)) & 255) as u8); i = i + 1; }}
}}
fn same(a: &Vec<u8>, b: &Vec<u8>) -> bool {{
    if a.len() != b.len() {{ return false; }}
    let mut i: usize = 0;
    while i < a.len() {{ if a[i] != b[i] {{ return false; }} i = i + 1; }}
    true
}}
{helpers}
fn check(start: &Vec<u8>, sh: &[u32; 8], proof: &Vec<u8>,
    ancestor: &Vec<u8>, ah: &[u32; 8], empty: &Vec<u8>,
    candidate: &Vec<u8>, supply: u64, depth: u64, expected: &Vec<u8>,
    accept: bool) -> bool {{
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_adopt_fork_segmented_finalized_ed25519(
        start, sh, proof, ancestor, ah, ancestor, ah, 77, &target,
        empty, candidate, supply, 166, 1, depth) {{
        Some(result) => accept && same(&result, expected),
        None => !accept,
    }}
}}
fn main() -> i32 {{
    let start = make_start();
    let ancestor = make_ancestor();
    let mut proof = make_proof();
    let candidate = make_candidate();
    let current = make_current();
    let current_wire = make_current_wire();
    let expected = make_expected();
    let empty: Vec<u8> = Vec::new();
    let sh: [u32; 8] = {words(digest(f["start"]))};
    let ah: [u32; 8] = {words(digest(f["ancestor"]))};
    let wrong: [u32; 8] = [0u32; 8];
    let ch: [u32; 8] = {words(digest(f["current"]))};
    let target: [u32; 8] = [4294967295u32; 8];
    // Prove a distinct current branch and select the lower-hash candidate.
    match native_chain::chain_snapshot_adopt_fork_segmented_finalized_ed25519(
        &start, &sh, &proof, &ancestor, &ah, &current, &ch, 77, &target,
        &current_wire, &candidate, 100, 166, 1, 1) {{
        Some(result) => {{ if !same(&result, &expected) {{ return 8; }} }},
        None => {{ return 8; }},
    }}
    if native_chain::chain_snapshot_adopt_fork_segmented_finalized_ed25519(
        &start, &sh, &proof, &ancestor, &ah, &current, &ch, 77, &target,
        &current_wire, &candidate, 100, 166, 1, 0).is_some() ||
       native_chain::chain_snapshot_adopt_fork_segmented_finalized_ed25519(
        &start, &sh, &proof, &ancestor, &ah, &current, &wrong, 77, &target,
        &current_wire, &candidate, 100, 166, 1, 1).is_some() {{ return 9; }}
    if !check(&start, &sh, &proof, &ancestor, &ah, &empty, &candidate,
        100, 0, &expected, true) {{ return 1; }}
    // The original entry point still limits finalized proofs to 64 records.
    if native_chain::chain_snapshot_adopt_fork_checkpoint_finalized_ed25519(
        &start, &sh, &proof, &ancestor, &ah, &ancestor, &ah, 77, &target,
        &empty, &candidate, 100, 166, 1, 0).is_some() {{ return 2; }}
    if !check(&start, &wrong, &proof, &ancestor, &ah, &empty, &candidate,
        100, 0, &expected, false) ||
       !check(&start, &sh, &proof, &ancestor, &ah, &empty, &candidate,
        99, 0, &expected, false) {{ return 3; }}
    // Signature in the second batch must be verified.
    let p: usize = 216 * 64 + 152;
    proof[p] = proof[p] ^ 1u8;
    if !check(&start, &sh, &proof, &ancestor, &ah, &empty, &candidate,
        100, 0, &expected, false) {{ return 4; }}
    proof[p] = proof[p] ^ 1u8;
    proof.push(0u8);
    if !check(&start, &sh, &proof, &ancestor, &ah, &empty, &candidate,
        100, 0, &expected, false) {{ return 5; }}
    let mut oversized: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < 216 * 257 {{ oversized.push(0u8); i = i + 1; }}
    if !check(&start, &sh, &oversized, &ancestor, &ah, &empty, &candidate,
        100, 0, &expected, false) {{ return 7; }}
    if !check(&ancestor, &ah, &empty, &ancestor, &ah, &empty, &candidate,
        100, 0, &expected, true) ||
       !check(&ancestor, &ah, &candidate, &ancestor, &ah, &empty, &candidate,
        100, 0, &expected, false) {{ return 6; }}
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
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)],
                       check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=180)
    print("Segmented finalized ancestry checks passed")


if __name__ == "__main__":
    main()
