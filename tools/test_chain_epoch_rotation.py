#!/usr/bin/env python3
"""Independent vectors for epoch-bound validator rotation and activation."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_epoch_finality_advance import epoch_vote
from test_chain_finality_certificate import declarations, key, sign
from test_chain_rotation_consumption import fixtures as rotation_fixtures
from test_chain_snapshot_range import digest
from test_native_modules import words


def tagged(state):
    assert len(state) == 200 and state[71] == 1
    return state[:71] + b"\2" + state[72:]


def fixtures():
    f, old_digest, new_digest = rotation_fixtures()
    old = sorted((key(bytes([i]) * 32), bytes([i]) * 32) for i in (1, 2, 3, 4))
    new = sorted((key(bytes([i]) * 32), bytes([i]) * 32) for i in (5, 6, 7))

    def cert(keys, msg, n):
        return b"".join(bytes([i]) + sign(keys[i][1], msg) for i in range(n))

    f.update(epoch_old=cert(old, epoch_vote(77, 3, 5, 9, digest(f["auth"]), old_digest), 3),
             epoch_new=cert(new, epoch_vote(77, 4, 10, 10, digest(f["activation"]), new_digest), 3),
             wrong_epoch=cert(old, epoch_vote(77, 4, 5, 9, digest(f["auth"]), old_digest), 3),
             wrong_new_epoch=cert(new, epoch_vote(77, 3, 10, 10, digest(f["activation"]), new_digest), 3),
             epoch_conflict=cert(new, epoch_vote(77, 4, 10, 10, digest(f["conflict"]), new_digest), 3),
             tagged=tagged(f["scheduled"]), next_tagged=tagged(f["next_state"]))
    return f


def generate():
    f = fixtures()
    helpers = "\n".join(declarations(n, d) for n, d in f.items())
    names = ("initial", "scheduled", "tagged", "activated", "next_tagged", "anchor", "auth",
             "activation", "conflict")
    hashes = "\n".join(f"let {n}_hash: [u32; 8] = {words(digest(f[n]))};" for n in names)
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
fn schedule(s: &Vec<u8>, sh: &[u32; 8], old: &Vec<u8>, anchor: &Vec<u8>,
    auth: &Vec<u8>, ah: &[u32; 8], proof: &Vec<u8>, finality: &Vec<u8>,
    epoch: u64, height: u64, new: &Vec<u8>, rot: &Vec<u8>) -> Option<Vec<u8>> {{
    let target: [u32; 8] = [4294967295u32; 8];
    native_chain::chain_validator_state_schedule_epoch_finality(s, sh, 77, old, anchor,
        auth, ah, proof, &target, 100, 101, 1, finality, epoch, height, new, rot)
}}
fn activate(s: &Vec<u8>, sh: &[u32; 8], auth: &Vec<u8>, end: &Vec<u8>,
    eh: &[u32; 8], new: &Vec<u8>, finality: &Vec<u8>, proof: &Vec<u8>) -> Option<Vec<u8>> {{
    let target: [u32; 8] = [4294967295u32; 8];
    native_chain::chain_validator_state_activate_epoch_finality(s, sh, 77, auth, end,
        eh, new, finality, proof, &target, 100, 101, 1)
}}
fn main() -> i32 {{
    {hashes}
    let initial = make_initial(); let tagged = make_tagged(); let legacy = make_scheduled();
    let active = make_activated(); let next = make_next_tagged();
    let old = make_old(); let new = make_new(); let anchor = make_anchor();
    let auth = make_auth(); let end = make_activation(); let conflict = make_conflict();
    let first = make_first(); let second = make_second(); let empty: Vec<u8> = Vec::new();
    let epoch_old = make_epoch_old(); let epoch_new = make_epoch_new();
    let legacy_old = make_old_finality(); let legacy_new = make_new_finality();
    let rotation = make_rotation(); let next_rotation = make_next_rotation();
    match schedule(&initial, &initial_hash, &old, &anchor, &auth, &auth_hash, &first,
        &epoch_old, 4, 10, &new, &rotation) {{
        Some(s) => {{ if !same(&s, &tagged) {{ return 1; }} }},
        None => {{ return 1; }},
    }}
    match activate(&tagged, &tagged_hash, &auth, &end, &activation_hash, &new,
        &epoch_new, &second) {{
        Some(s) => {{ if !same(&s, &active) {{ return 2; }} }},
        None => {{ return 2; }},
    }}
    match schedule(&active, &{words(digest(f["activated"]))}, &new, &end, &end,
        &activation_hash, &empty, &epoch_new, 5, 11, &old, &next_rotation) {{
        Some(s) => {{ if !same(&s, &next) {{ return 3; }} }},
        None => {{ return 3; }},
    }}
    let wrong_epoch = make_wrong_epoch(); let wrong_new = make_wrong_new_epoch();
    if schedule(&initial, &initial_hash, &old, &anchor, &auth, &auth_hash, &first,
        &legacy_old, 4, 10, &new, &rotation).is_some() ||
       schedule(&initial, &initial_hash, &old, &anchor, &auth, &auth_hash, &first,
        &wrong_epoch, 4, 10, &new, &rotation).is_some() ||
       activate(&tagged, &tagged_hash, &auth, &end, &activation_hash, &new,
        &legacy_new, &second).is_some() ||
       activate(&tagged, &tagged_hash, &auth, &end, &activation_hash, &new,
        &wrong_new, &second).is_some() {{ return 4; }}
    // Each activation API must reject the other protocol's pending state,
    // even when the supplied certificate would otherwise be valid for it.
    if activate(&legacy, &scheduled_hash, &auth, &end, &activation_hash, &new,
        &epoch_new, &second).is_some() {{ return 5; }}
    let target: [u32; 8] = [4294967295u32; 8];
    if native_chain::chain_validator_state_activate(&tagged, &tagged_hash, 77, &auth,
        &end, &activation_hash, &new, &legacy_new, &second, &target, 100, 101, 1).is_some() {{
        return 6;
    }}
    if activate(&tagged, &tagged_hash, &auth, &conflict, &conflict_hash, &new,
        &epoch_new, &second).is_some() ||
       schedule(&tagged, &tagged_hash, &old, &anchor, &auth, &auth_hash, &first,
        &epoch_old, 4, 10, &new, &rotation).is_some() {{ return 7; }}
    let epoch_conflict = make_epoch_conflict(); let competing = make_competing();
    if activate(&tagged, &tagged_hash, &auth, &conflict, &conflict_hash, &new,
        &epoch_conflict, &second).is_some() ||
       schedule(&initial, &initial_hash, &old, &anchor, &auth, &auth_hash, &first,
        &epoch_old, 4, 10, &new, &competing).is_some() {{ return 8; }}
    let mut corrupt = make_second(); corrupt[184] = corrupt[184] ^ 1u8;
    if activate(&tagged, &tagged_hash, &auth, &end, &activation_hash, &new,
        &epoch_new, &corrupt).is_some() {{ return 8; }}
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
    print("Epoch rotation checks passed")


if __name__ == "__main__":
    main()
