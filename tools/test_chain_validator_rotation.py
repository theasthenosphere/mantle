#!/usr/bin/env python3
"""Verify epoch-bound validator rotation with independent signed vectors."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_finality_certificate import declarations, key, set_digest, sign, vote
from test_chain_snapshot_range import digest, snapshot
from test_native_modules import words


def rotation(chain, old_epoch, old_activation, new_epoch, new_activation,
             height, snapshot_hash, old_hash, new_hash):
    return (b"UBEL-VALROT-v1\0" + struct.pack(">QQQQQQ", chain, old_epoch, old_activation,
            new_epoch, new_activation, height) + snapshot_hash + old_hash + new_hash)


def fixtures():
    old = sorted((key(bytes([i])*32), bytes([i])*32) for i in (1, 2, 3, 4))
    new = sorted(key(bytes([i])*32) for i in (5, 6, 7))
    old_keys = [p[0] for p in old]
    old_hash, new_hash = set_digest(77, old_keys), set_digest(77, new)
    snap = snapshot(9, 100, bytes(range(32)), [100], [0], old_keys[0])
    other = snapshot(9, 100, bytes(range(32)), [99], [0], old_keys[0])
    sh, oh = digest(snap), digest(other)

    def cert(message, indices=(0, 1, 2)):
        return b"".join(bytes([i]) + sign(old[i][1], message) for i in indices)

    def rot(**changes):
        fields = dict(chain=77, old_epoch=3, old_activation=5, new_epoch=4,
                      new_activation=12, height=9, snapshot_hash=sh,
                      old_hash=old_hash, new_hash=new_hash)
        fields.update(changes)
        return rotation(**fields)

    bad_new = sorted(new[:2] + [(1).to_bytes(32, "little")])
    bad_hash = set_digest(77, bad_new)
    return dict(snap=snap, other=other, old=b"".join(old_keys), new=b"".join(new),
                bad_new=b"".join(bad_new), finality=cert(vote(77, 9, sh, old_hash)),
                other_finality=cert(vote(77, 9, oh, old_hash)), rotation=cert(rot()),
                wrong_chain=cert(rot(chain=78)), wrong_epoch=cert(rot(old_epoch=2)),
                wrong_activation=cert(rot(new_activation=13)),
                wrong_snapshot=cert(rot(snapshot_hash=oh)), wrong_set=cert(rot(new_hash=bytes(32))),
                bad_rotation=cert(rot(new_hash=bad_hash))), old_hash, new_hash


def generate():
    data, old_hash, new_hash = fixtures()
    helpers = "\n".join(declarations(n, d) for n, d in data.items())
    return f"""
fn append_word(out: &mut Vec<u8>, word: u64) {{
    let mut i: usize = 0;
    while i < 8 {{ out.push(((word >> (8*i)) & 255) as u8); i = i+1; }}
}}
{helpers}
fn check(s: &Vec<u8>, sh: &[u32; 8], old: &Vec<u8>, oh: &[u32; 8],
    finality: &Vec<u8>, new: &Vec<u8>, rot: &Vec<u8>, old_epoch: u64,
    old_activation: u64, new_epoch: u64, activation: u64, expected: &[u32; 8],
    accept: bool) -> bool {{
    match native_chain::chain_validator_rotation_verify(s, sh, 77, old_epoch,
        old_activation, old, oh, finality, new_epoch, activation, new, rot) {{
        Some(h) => accept && native_ledger::ledger_equal(&h, expected),
        None => !accept,
    }}
}}
fn main() -> i32 {{
    let s = make_snap(); let other = make_other();
    let old = make_old(); let new = make_new(); let bad_new = make_bad_new();
    let finality = make_finality(); let other_finality = make_other_finality();
    let mut rot = make_rotation(); let bad_rot = make_bad_rotation();
    let sh: [u32; 8] = {words(digest(data["snap"]))};
    let other_hash: [u32; 8] = {words(digest(data["other"]))};
    let oh: [u32; 8] = {words(old_hash)};
    let nh: [u32; 8] = {words(new_hash)};
    let wrong: [u32; 8] = [0u32; 8];
    if !check(&s, &sh, &old, &oh, &finality, &new, &rot, 3, 5, 4, 12, &nh, true) {{
        return 1;
    }}
    // Epoch, activation and finality-height constraints are independent of signatures.
    if !check(&s, &sh, &old, &oh, &finality, &new, &rot, 4, 5, 5, 12, &nh, false) ||
       !check(&s, &sh, &old, &oh, &finality, &new, &rot, 3, 6, 4, 12, &nh, false) ||
       !check(&s, &sh, &old, &oh, &finality, &new, &rot, 3, 5, 5, 12, &nh, false) ||
       !check(&s, &sh, &old, &oh, &finality, &new, &rot, 3, 5, 4, 9, &nh, false) ||
       !check(&s, &sh, &old, &oh, &finality, &new, &rot, 3, 10, 4, 12, &nh, false) ||
       !check(&s, &sh, &old, &oh, &finality, &new, &rot,
              18446744073709551615u64, 5, 0, 12, &nh, false) {{ return 2; }}
    let a = make_wrong_chain(); let b = make_wrong_epoch();
    let c = make_wrong_activation(); let d = make_wrong_snapshot(); let e = make_wrong_set();
    if !check(&s, &sh, &old, &oh, &finality, &new, &a, 3, 5, 4, 12, &nh, false) ||
       !check(&s, &sh, &old, &oh, &finality, &new, &b, 3, 5, 4, 12, &nh, false) ||
       !check(&s, &sh, &old, &oh, &finality, &new, &c, 3, 5, 4, 12, &nh, false) ||
       !check(&s, &sh, &old, &oh, &finality, &new, &d, 3, 5, 4, 12, &nh, false) ||
       !check(&s, &sh, &old, &oh, &finality, &new, &e, 3, 5, 4, 12, &nh, false) {{
        return 3;
    }}
    // Finality votes cannot be replayed as rotation votes, or across snapshots.
    if !check(&s, &sh, &old, &oh, &finality, &new, &finality, 3, 5, 4, 12, &nh, false) ||
       !check(&other, &other_hash, &old, &oh, &other_finality, &new, &rot,
              3, 5, 4, 12, &nh, false) ||
       !check(&s, &sh, &old, &wrong, &finality, &new, &rot, 3, 5, 4, 12, &nh, false) ||
       !check(&s, &sh, &old, &oh, &finality, &bad_new, &bad_rot, 3, 5, 4, 12, &nh, false) {{
        return 4;
    }}
    rot[65] = rot[0];
    if !check(&s, &sh, &old, &oh, &finality, &new, &rot, 3, 5, 4, 12, &nh, false) {{
        return 5;
    }}
    rot = make_rotation();
    rot.push(0u8);
    if !check(&s, &sh, &old, &oh, &finality, &new, &rot, 3, 5, 4, 12, &nh, false) {{
        return 6;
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
    print("Validator rotation checks passed")


if __name__ == "__main__":
    main()
