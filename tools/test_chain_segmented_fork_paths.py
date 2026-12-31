#!/usr/bin/env python3
"""Check segmented fork adoption against independently encoded signed paths."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_segmented_range import FIXTURE, oracle
from test_chain_snapshot_range import digest, snapshot
from test_chain_replay_ed25519 import block_hash, root
from test_native_modules import words

# OpenSSL/cryptography signature for the next transfer with nonce 65,
# generated from the deterministic seed used by the segmented fixture.
NEXT_SIGNATURE = bytes.fromhex(
    "610bdd14b672f42bb106c32e050577bd99b64be8050f0987f9226bda815113196"
    "527e6ba8edf6c336643fdb58aa97fc90255eec302e938caf0f42d23679d6e09")


def fixtures():
    start, proof, current = oracle()
    keys = [bytes.fromhex(k) for k in json.loads(FIXTURE.read_text())["public_keys"]]
    last = proof[-216:]
    parent = block_hash(65, 165, 0, last[24:56], last[56:88])
    state = root([34, 66], [66, 0])
    next_record = (struct.pack(">QQQ", 66, 166, 0) + parent + state
                   + struct.pack(">QQQQ", 0, 1, 65, 1) + keys[0] + NEXT_SIGNATURE)
    head = block_hash(66, 166, 0, parent, state)
    expected = snapshot(66, 166, head, [34, 66], [66, 0], b"".join(keys))
    return dict(start=start, proof=proof, current=current, next=next_record, expected=expected)


def declarations(name, data):
    padded = data + bytes((-len(data)) % 8)
    parts, calls = [], []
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
    hashes = "\n".join(f"let {n}_hash: [u32; 8] = {words(digest(f[n]))};"
                       for n in ("start", "current"))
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
fn check(start: &Vec<u8>, sh: &[u32; 8], finalized_proof: &Vec<u8>,
    ancestor: &Vec<u8>, ah: &[u32; 8], current: &Vec<u8>, ch: &[u32; 8],
    current_proof: &Vec<u8>, candidate: &Vec<u8>, expected: &Vec<u8>,
    depth: u64, ceiling: u64, accept: bool) -> bool {{
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_snapshot_adopt_fork_segmented_paths_ed25519(
        start, sh, finalized_proof, ancestor, ah, current, ch, 77, &target,
        current_proof, candidate, 100, ceiling, 1, depth) {{
        Some(result) => accept && same(&result, expected),
        None => !accept,
    }}
}}
fn main() -> i32 {{
    let start = make_start();
    let current = make_current();
    let mut proof = make_proof();
    let next = make_next();
    let expected = make_expected();
    let mut candidate = make_proof();
    let mut i: usize = 0;
    while i < next.len() {{ candidate.push(next[i]); i = i + 1; }}
    let empty: Vec<u8> = Vec::new();
    {hashes}
    let wrong: [u32; 8] = [0u32; 8];
    // Current path 65 blocks and candidate path 66 blocks.
    if !check(&start, &start_hash, &empty, &start, &start_hash, &current, &current_hash,
        &proof, &candidate, &expected, 65, 166, true) {{ return 1; }}
    if !check(&start, &start_hash, &empty, &start, &start_hash, &current, &current_hash,
        &proof, &candidate, &expected, 64, 166, false) ||
       !check(&start, &start_hash, &empty, &start, &start_hash, &current, &wrong,
        &proof, &candidate, &expected, 65, 166, false) ||
       !check(&start, &start_hash, &empty, &start, &start_hash, &current, &current_hash,
        &proof, &candidate, &expected, 65, 165, false) ||
       !check(&start, &start_hash, &empty, &start, &start_hash, &current, &current_hash,
        &proof, &next, &expected, 65, 166, false) {{ return 2; }}
    // The same 65-block proof can establish finalized ancestry. Candidate
    // then extends that ancestor by one signed block.
    if !check(&start, &start_hash, &proof, &current, &current_hash, &current, &current_hash,
        &empty, &next, &expected, 0, 166, true) {{ return 3; }}
    let p: usize = 216 * 64 + 152;
    proof[p] = proof[p] ^ 1u8;
    if !check(&start, &start_hash, &proof, &current, &current_hash, &current, &current_hash,
        &empty, &next, &expected, 0, 166, false) ||
       !check(&start, &start_hash, &empty, &start, &start_hash, &current, &current_hash,
        &proof, &candidate, &expected, 65, 166, false) {{ return 4; }}
    candidate[p] = candidate[p] ^ 1u8;
    if !check(&start, &start_hash, &empty, &start, &start_hash, &current, &current_hash,
        &make_proof(), &candidate, &expected, 65, 166, false) {{ return 5; }}
    candidate.push(0u8);
    if !check(&start, &start_hash, &empty, &start, &start_hash, &current, &current_hash,
        &make_proof(), &candidate, &expected, 65, 166, false) {{ return 6; }}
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
    print("Segmented fork path checks passed")


if __name__ == "__main__":
    main()
