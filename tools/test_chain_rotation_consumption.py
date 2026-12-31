#!/usr/bin/env python3
"""Independent state encoding and signed rotation/activation transition checks."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_finality_certificate import declarations, key, set_digest, sign, vote
from test_chain_replay_ed25519 import KEYS, block_hash, record, root
from test_chain_snapshot_range import digest, snapshot
from test_chain_validator_rotation import rotation
from test_native_modules import words


def active(epoch, activation, validators, height, anchor):
    return (b"UBEL-VSTATE-v1\0" + struct.pack(">QQQ", 77, epoch, activation)
            + validators + b"\0" + struct.pack(">Q", height) + anchor)


def pending(old, epoch, activation, validators, height, authorization):
    assert len(old) == 112 and old[71] == 0
    return (old[:71] + b"\1" + old[72:] + struct.pack(">QQ", epoch, activation)
            + validators + struct.pack(">Q", height) + authorization)


def fixtures():
    old = sorted((key(bytes([i])*32), bytes([i])*32) for i in (1, 2, 3, 4))
    new = sorted((key(bytes([i])*32), bytes([i])*32) for i in (5, 6, 7))
    oh, nh = set_digest(77, [k for k, _ in old]), set_digest(77, [k for k, _ in new])
    registry = b"".join(KEYS)
    parent = bytes(range(32))
    r1, r2 = root([75, 25, 0], [1, 0, 0]), root([75, 15, 10], [1, 1, 0])
    h1 = block_hash(9, 100, 123, parent, r1)
    h2 = block_hash(10, 101, 456, h1, r2)
    anchor = snapshot(8, 99, parent, [100, 0, 0], [0, 0, 0], registry)
    auth = snapshot(9, 100, h1, [75, 25, 0], [1, 0, 0], registry)
    activation = snapshot(10, 101, h2, [75, 15, 10], [1, 1, 0], registry)
    conflict = snapshot(10, 101, h2, [74, 16, 10], [1, 1, 0], registry)
    first = record(9, 100, 123, parent, r1, 0, 1, 0, 25)
    second = record(10, 101, 456, h1, r2, 1, 2, 0, 10)

    def cert(keys, message, n=3):
        return b"".join(bytes([i]) + sign(keys[i][1], message) for i in range(n))

    def rot(height):
        return rotation(77, 3, 5, 4, height, 9, digest(auth), oh, nh)

    initial = active(3, 5, oh, 8, digest(anchor))
    scheduled = pending(initial, 4, 10, nh, 9, digest(auth))
    activated = active(4, 10, nh, 10, digest(activation))
    next_state = pending(activated, 5, 11, oh, 10, digest(activation))
    next_rotation = rotation(77, 4, 10, 5, 11, 10, digest(activation), nh, oh)
    conflict_rotation = rotation(77, 4, 10, 5, 11, 10, digest(conflict), nh, oh)
    return dict(old=b"".join(k for k, _ in old), new=b"".join(k for k, _ in new),
                anchor=anchor, auth=auth, activation=activation, conflict=conflict,
                first=first, second=second, initial=initial, scheduled=scheduled,
                activated=activated, next_state=next_state,
                old_finality=cert(old, vote(77, 9, digest(auth), oh)),
                rotation=cert(old, rot(10)), competing=cert(old, rot(11)),
                distant=cert(old, rot(266)),
                new_finality=cert(new, vote(77, 10, digest(activation), nh)),
                conflict_finality=cert(new, vote(77, 10, digest(conflict), nh)),
                next_rotation=cert(new, next_rotation),
                conflict_rotation=cert(new, conflict_rotation)), oh, nh


def generate():
    f, oh, nh = fixtures()
    helpers = "\n".join(declarations(n, d) for n, d in f.items())
    names = ("anchor", "auth", "activation", "conflict", "initial", "scheduled", "activated")
    hashes = "\n".join(f"let {n}_hash: [u32; 8] = {words(digest(f[n]))};" for n in names)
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
fn schedule(s: &Vec<u8>, sh: &[u32; 8], old: &Vec<u8>, anchor: &Vec<u8>,
    auth: &Vec<u8>, ah: &[u32; 8], proof: &Vec<u8>, finality: &Vec<u8>,
    epoch: u64, height: u64, new: &Vec<u8>, rot: &Vec<u8>) -> Option<Vec<u8>> {{
    let target: [u32; 8] = [4294967295u32; 8];
    native_chain::chain_validator_state_schedule(s, sh, 77, old, anchor, auth, ah, proof,
        &target, 100, 101, 1, finality, epoch, height, new, rot)
}}
fn activate(s: &Vec<u8>, sh: &[u32; 8], auth: &Vec<u8>, end: &Vec<u8>,
    eh: &[u32; 8], new: &Vec<u8>, finality: &Vec<u8>, proof: &Vec<u8>) -> Option<Vec<u8>> {{
    let target: [u32; 8] = [4294967295u32; 8];
    native_chain::chain_validator_state_activate(s, sh, 77, auth, end, eh, new,
        finality, proof, &target, 100, 101, 1)
}}
fn main() -> i32 {{
    let old = make_old(); let new = make_new();
    let anchor = make_anchor(); let auth = make_auth(); let end = make_activation();
    let conflict = make_conflict(); let first = make_first(); let second = make_second();
    let initial = make_initial(); let scheduled = make_scheduled(); let active = make_activated();
    let finality = make_old_finality(); let rot = make_rotation(); let competing = make_competing();
    let distant = make_distant(); let nf = make_new_finality(); let cf = make_conflict_finality();
    let nr = make_next_rotation(); let cr = make_conflict_rotation(); let next = make_next_state();
    let empty: Vec<u8> = Vec::new(); let wrong: [u32; 8] = [0u32; 8];
    {hashes}
    match native_chain::chain_validator_state_initialize(77, 3, 5, &old, 8, &anchor_hash) {{
        Some(s) => {{ if !same(&s, &initial) {{ return 1; }} }},
        None => {{ return 1; }},
    }}
    match schedule(&initial, &initial_hash, &old, &anchor, &auth, &auth_hash, &first,
        &finality, 4, 10, &new, &rot) {{
        Some(s) => {{ if !same(&s, &scheduled) {{ return 2; }} }},
        None => {{ return 2; }},
    }}
    // Competing valid schedules cannot replace the pending transition.
    if schedule(&scheduled, &scheduled_hash, &old, &anchor, &auth, &auth_hash, &first,
        &finality, 4, 11, &new, &competing).is_some() ||
       schedule(&initial, &initial_hash, &old, &anchor, &auth, &auth_hash, &first,
        &finality, 4, 266, &new, &distant).is_some() ||
       schedule(&initial, &wrong, &old, &anchor, &auth, &auth_hash, &first,
        &finality, 4, 10, &new, &rot).is_some() ||
       schedule(&initial, &initial_hash, &old, &anchor, &auth, &auth_hash, &empty,
        &finality, 4, 10, &new, &rot).is_some() {{ return 3; }}
    match activate(&scheduled, &scheduled_hash, &auth, &end, &activation_hash, &new, &nf, &second) {{
        Some(s) => {{ if !same(&s, &active) {{ return 4; }} }},
        None => {{ return 4; }},
    }}
    if activate(&initial, &initial_hash, &auth, &end, &activation_hash, &new, &nf, &second).is_some() ||
       activate(&active, &scheduled_hash, &auth, &end, &activation_hash, &new, &nf, &second).is_some() ||
       activate(&scheduled, &wrong, &auth, &end, &activation_hash, &new, &nf, &second).is_some() ||
       activate(&scheduled, &scheduled_hash, &auth, &conflict, &conflict_hash, &new, &cf, &second).is_some() ||
       activate(&scheduled, &scheduled_hash, &auth, &end, &activation_hash, &old, &finality, &second).is_some() {{
        return 5;
    }}
    // A subsequent rotation must descend from the activated checkpoint.
    match schedule(&active, &{words(digest(f["activated"]))}, &new, &end, &end, &activation_hash,
        &empty, &nf, 5, 11, &old, &nr) {{
        Some(s) => {{ if !same(&s, &next) {{ return 6; }} }},
        None => {{ return 6; }},
    }}
    if schedule(&active, &{words(digest(f["activated"]))}, &new, &end, &conflict,
        &conflict_hash, &empty, &cf, 5, 11, &old, &cr).is_some() {{ return 7; }}
    let mut bad = make_second(); bad[152] = bad[152] ^ 1u8;
    if activate(&scheduled, &scheduled_hash, &auth, &end, &activation_hash, &new, &nf, &bad).is_some() {{
        return 8;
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
        subprocess.run([str(binary)], check=True, timeout=180)
    print("Rotation consumption checks passed")


if __name__ == "__main__":
    main()
