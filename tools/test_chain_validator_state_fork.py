#!/usr/bin/env python3
"""Independent signed fork paths against an authenticated validator anchor."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_epoch_finality_advance import digest, epoch_vote
from test_chain_finality_certificate import declarations, key, set_digest, sign
from test_chain_replay_ed25519 import KEYS, block_hash, record, root
from test_chain_rotation_consumption import active, pending
from test_chain_snapshot_range import snapshot
from test_native_modules import words


def fixtures():
    registry = b"".join(KEYS)
    seed = bytes(range(32))
    validator = key(seed)
    validator_digest = set_digest(77, [validator])
    parent = bytes(range(32))
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, parent, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    first = record(1, 101, 123, parent, r1, 0, 1, 0, 25)
    second = record(2, 102, 456, h1, r2, 1, 2, 0, 10)
    choices = [(block_hash(2, 102, n, h1, r2), n) for n in range(32)]
    low, low_nonce = min(choices)
    high, high_nonce = max(choices)
    assert low < high
    def wire(n):
        return second[:16] + struct.pack(">Q", n) + second[24:]
    start = snapshot(0, 100, parent, [100, 0, 0], [0, 0, 0], registry)
    mid = snapshot(1, 101, h1, [75, 25, 0], [1, 0, 0], registry)
    low_snap = snapshot(2, 102, low, [75, 15, 10], [1, 1, 0], registry)
    high_snap = snapshot(2, 102, high, [75, 15, 10], [1, 1, 0], registry)
    state = active(3, 0, validator_digest, 0, digest(start))
    return dict(start=start, mid=mid, low=low_snap, high=high_snap, first=first,
                low_wire=wire(low_nonce), high_wire=wire(high_nonce), state=state,
                wrong_height=active(3, 0, validator_digest, 1, digest(start)),
                pending=pending(state, 4, 3, validator_digest, 1, digest(mid)),
                extension=first + wire(high_nonce), validator=validator,
                advanced=active(3, 0, validator_digest, 1, digest(mid)),
                certificate=b"\0" + sign(seed, epoch_vote(77, 3, 0, 1, digest(mid), validator_digest)))


def generate():
    f = fixtures()
    helpers = "\n".join(declarations(n, d) for n, d in f.items())
    hashes = "\n".join(f"let {n}_hash: [u32; 8] = {words(digest(f[n]))};"
                       for n in ("state", "start", "mid", "low", "high", "wrong_height", "pending", "advanced"))
    return f"""
fn append_word(out: &mut Vec<u8>, word: u64) {{
    let mut i: usize = 0;
    while i < 8 {{ out.push(((word >> (8*i)) & 255) as u8); i = i + 1; }}
}}
fn same(a: &Vec<u8>, b: &Vec<u8>) -> bool {{
    if a.len() != b.len() {{ return false; }}
    let mut i: usize = 0;
    while i < a.len() {{ if a[i] != b[i] {{ return false; }} i = i + 1; }}
    true
}}
{helpers}
fn check(state: &Vec<u8>, sh: &[u32; 8], anchor: &Vec<u8>, ap: &Vec<u8>,
    ancestor: &Vec<u8>, ah: &[u32; 8], current: &Vec<u8>, ch: &[u32; 8],
    cp: &Vec<u8>, candidate: &Vec<u8>, expected: &Vec<u8>,
    depth: u64, supply: u64, step: u64, accept: bool) -> bool {{
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_validator_state_adopt_fork(state, sh, 77, anchor, ap,
        ancestor, ah, current, ch, cp, candidate, &target, supply, 200, step, depth) {{
        Some(s) => accept && same(&s, expected),
        None => !accept,
    }}
}}
fn main() -> i32 {{
    {hashes}
    let state = make_state(); let start = make_start(); let mid = make_mid();
    let low = make_low(); let high = make_high(); let first = make_first();
    let low_wire = make_low_wire(); let high_wire = make_high_wire();
    let empty: Vec<u8> = Vec::new(); let wrong: [u32; 8] = [0u32; 8];
    if !check(&state, &state_hash, &start, &first, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &low_wire, &low, 1, 100, 1, true) {{ return 1; }}
    // A finality certificate must never accept an anchor at the same height;
    // this is an independent negative vector for the monotonicity boundary.
    if check(&state, &state_hash, &start, &empty, &start, &start_hash, &start,
        &start_hash, &empty, &start, &start, 0, 100, 1, true) {{ return 10; }}
    if !check(&state, &state_hash, &start, &empty, &start, &start_hash, &start, &start_hash,
        &empty, &make_extension(), &high, 0, 100, 1, true) {{ return 2; }}
    if !check(&state, &state_hash, &start, &first, &mid, &mid_hash, &low, &low_hash,
        &low_wire, &high_wire, &high, 1, 100, 1, false) ||
       !check(&state, &state_hash, &start, &first, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &low_wire, &low, 0, 100, 1, false) ||
       !check(&state, &wrong, &start, &first, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &low_wire, &low, 1, 100, 1, false) ||
       !check(&state, &state_hash, &start, &first, &mid, &wrong, &high, &high_hash,
        &high_wire, &low_wire, &low, 1, 100, 1, false) ||
       !check(&state, &state_hash, &start, &first, &mid, &mid_hash, &high, &wrong,
        &high_wire, &low_wire, &low, 1, 100, 1, false) ||
       !check(&state, &state_hash, &start, &first, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &low_wire, &low, 1, 99, 1, false) ||
       !check(&state, &state_hash, &start, &first, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &low_wire, &low, 1, 100, 0, false) {{ return 3; }}
    // Check the public entry point's input framing limits independently.
    let mut oversize: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < 216 * 257 {{ oversize.push(0u8); i = i + 1; }}
    let mut partial = make_low_wire(); partial.push(0u8);
    let mut bad_state = make_state(); bad_state.push(0u8);
    if !check(&state, &state_hash, &start, &first, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &oversize, &low, 1, 100, 1, false) ||
       !check(&state, &state_hash, &start, &first, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &partial, &low, 1, 100, 1, false) ||
       !check(&state, &state_hash, &start, &first, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &empty, &low, 1, 100, 1, false) ||
       !check(&bad_state, &state_hash, &start, &first, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &low_wire, &low, 1, 100, 1, false) {{ return 11; }}
    let wrong_height = make_wrong_height(); let pending = make_pending();
    if !check(&wrong_height, &wrong_height_hash, &start, &first, &mid, &mid_hash,
        &high, &high_hash, &high_wire, &low_wire, &low, 1, 100, 1, false) ||
       !check(&pending, &pending_hash, &start, &first, &mid, &mid_hash,
        &high, &high_hash, &high_wire, &low_wire, &low, 1, 100, 1, false) {{ return 4; }}
    // Advance the finalized anchor with a real epoch certificate, then
    // adopt a fork above it. The old anchor cannot be used after advancement.
    let validator = make_validator(); let certificate = make_certificate();
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_validator_state_advance_finality(&state, &state_hash, 77,
        &validator, &start, &mid, &mid_hash, &certificate, &first, &target, 100, 200, 1) {{
        Some(s) => {{ if !same(&s, &make_advanced()) {{ return 6; }} }},
        None => {{ return 6; }},
    }}
    let advanced = make_advanced();
    if !check(&advanced, &advanced_hash, &mid, &empty, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &low_wire, &low, 1, 100, 1, true) ||
       !check(&advanced, &advanced_hash, &start, &empty, &start, &start_hash, &start,
        &start_hash, &empty, &make_extension(), &high, 0, 100, 1, false) {{ return 7; }}
    let mut bad_anchor = make_first(); bad_anchor[184] = bad_anchor[184] ^ 1u8;
    let mut bad_current = make_high_wire(); bad_current[184] = bad_current[184] ^ 1u8;
    let mut bad_candidate = make_low_wire(); bad_candidate[184] = bad_candidate[184] ^ 1u8;
    if !check(&state, &state_hash, &start, &bad_anchor, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &low_wire, &low, 1, 100, 1, false) ||
       !check(&state, &state_hash, &start, &first, &mid, &mid_hash, &high, &high_hash,
        &bad_current, &low_wire, &low, 1, 100, 1, false) ||
       !check(&state, &state_hash, &start, &first, &mid, &mid_hash, &high, &high_hash,
        &high_wire, &bad_candidate, &low, 1, 100, 1, false) ||
       !check(&state, &state_hash, &start, &first, &start, &start_hash, &start, &start_hash,
        &empty, &first, &mid, 0, 100, 1, false) {{ return 5; }}
    0
}}
"""


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        source, binary = Path(tmp) / "test.ub", Path(tmp) / "test.elf"
        source.write_text(generate())
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=180)
    print("Validator-anchored fork adoption checks passed")


if __name__ == "__main__":
    main()
