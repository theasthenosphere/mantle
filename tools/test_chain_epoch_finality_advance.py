#!/usr/bin/env python3
"""Independent signed vectors for epoch-bound finality anchor advancement."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_finality_certificate import declarations, key, set_digest, sign, vote
from test_chain_replay_ed25519 import block_hash, record, root
from test_chain_rotation_consumption import active, pending
from test_chain_snapshot_range import snapshot
from test_native_modules import words


def digest(data):
    return hashlib.sha256(data).digest()


def epoch_vote(chain, epoch, activation, height, snap, validators):
    return (b"MANTLE-EPOCHFINAL-v1\0" + struct.pack(">QQQQ", chain, epoch, activation, height)
            + snap + validators)


def fixtures():
    seed = bytes(range(32))
    public = key(seed)
    validators = public
    vd = set_digest(77, [public])
    parent = bytes(range(32))
    # Use independent transfer keys from the established signed-record oracle.
    from test_chain_replay_ed25519 import KEYS
    registry = b"".join(KEYS)
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, parent, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    h2 = block_hash(2, 102, 456, h1, r2)
    start = snapshot(0, 100, parent, [100, 0, 0], [0, 0, 0], registry)
    mid = snapshot(1, 101, h1, [75, 25, 0], [1, 0, 0], registry)
    end = snapshot(2, 102, h2, [75, 15, 10], [1, 1, 0], registry)
    first = record(1, 101, 123, parent, r1, 0, 1, 0, 25)
    second = record(2, 102, 456, h1, r2, 1, 2, 0, 10)
    initial = active(3, 0, vd, 0, digest(start))
    advanced = active(3, 0, vd, 1, digest(mid))
    final = active(3, 0, vd, 2, digest(end))

    def cert(message):
        return b"\0" + sign(seed, message)

    msg = epoch_vote(77, 3, 0, 1, digest(mid), vd)
    # Three valid signers require all three votes. A fourth, nonvoting
    # identity key must invalidate the set even with three valid signatures.
    pairs = sorted((key(bytes([i]) * 32), bytes([i]) * 32) for i in (1, 2, 3))
    multi_keys = [k for k, _ in pairs]
    multi_digest = set_digest(77, multi_keys)
    multi_msg = epoch_vote(77, 3, 0, 1, digest(mid), multi_digest)
    multi_cert = b"".join(bytes([i]) + sign(sk, multi_msg) for i, (_, sk) in enumerate(pairs))
    invalid_keys = sorted(multi_keys + [(1).to_bytes(32, "little")])
    invalid_digest = set_digest(77, invalid_keys)
    invalid_msg = epoch_vote(77, 3, 0, 1, digest(mid), invalid_digest)
    invalid_cert = b"".join(bytes([invalid_keys.index(k)]) + sign(sk, invalid_msg) for k, sk in pairs)
    conflict = snapshot(1, 101, h1, [74, 26, 0], [1, 0, 0], registry)
    return dict(start=start, mid=mid, end=end, first=first, second=second,
                validators=validators, initial=initial, advanced=advanced, final=final,
                cert=cert(msg), next_cert=cert(epoch_vote(77, 3, 0, 2, digest(end), vd)),
                wrong_epoch=cert(epoch_vote(77, 4, 0, 1, digest(mid), vd)),
                wrong_activation=cert(epoch_vote(77, 3, 1, 1, digest(mid), vd)),
                wrong_chain=cert(epoch_vote(78, 3, 0, 1, digest(mid), vd)),
                fixed_domain=cert(vote(77, 1, digest(mid), vd)),
                multi_validators=b"".join(multi_keys),
                multi_state=active(3, 0, multi_digest, 0, digest(start)),
                multi_cert=multi_cert, invalid_validators=b"".join(invalid_keys),
                invalid_state=active(3, 0, invalid_digest, 0, digest(start)),
                invalid_cert=invalid_cert, conflict=conflict,
                conflict_cert=cert(epoch_vote(77, 3, 0, 1, digest(conflict), vd)),
                pending=pending(initial, 4, 4, vd, 1, digest(mid)))


def generate():
    f = fixtures()
    helpers = "\n".join(declarations(name, value) for name, value in f.items())
    hashes = "\n".join(f"let {name}_hash: [u32; 8] = {words(digest(f[name]))};"
                       for name in ("initial", "advanced", "start", "mid", "end", "multi_state", "invalid_state", "conflict", "pending"))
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
fn advance(state: &Vec<u8>, trusted: &[u32; 8], validators: &Vec<u8>, start: &Vec<u8>,
    end: &Vec<u8>, end_hash: &[u32; 8], cert: &Vec<u8>, records: &Vec<u8>,
    supply: u64, step: u64) -> Option<Vec<u8>> {{
    let target: [u32; 8] = [4294967295u32; 8];
    native_chain::chain_validator_state_advance_finality(state, trusted, 77, validators,
        start, end, end_hash, cert, records, &target, supply, 200, step)
}}
fn main() -> i32 {{
    {hashes}
    // Digest-boundary regression: valid prime-order keys remain accepted,
    // while a malformed/non-prime-order all-zero key is rejected before any
    // validator state can commit its digest.
    let valid_validators = make_validators();
    if native_chain::chain_finality_validator_digest(77, &valid_validators).is_none() {{ return 12; }}
    let mut invalid_validator: Vec<u8> = Vec::new();
    let mut invalid_i: usize = 0;
    while invalid_i < 32 {{ invalid_validator.push(0u8); invalid_i = invalid_i + 1; }}
    if native_chain::chain_finality_validator_digest(77, &invalid_validator).is_some() {{ return 13; }}
    let initial = make_initial(); let advanced = make_advanced(); let final_state = make_final();
    let start = make_start(); let mid = make_mid(); let end = make_end();
    let first = make_first(); let second = make_second(); let validators = make_validators();
    let cert = make_cert(); let next_cert = make_next_cert();
    let wrong: [u32; 8] = [0u32; 8];
    match advance(&initial, &initial_hash, &validators, &start, &mid, &mid_hash, &cert, &first, 100, 2) {{
        Some(s) => {{ if !same(&s, &advanced) {{ return 1; }} }},
        None => {{ return 1; }},
    }}
    match advance(&advanced, &advanced_hash, &validators, &mid, &end, &end_hash,
        &next_cert, &second, 100, 2) {{
        Some(s) => {{ if !same(&s, &final_state) {{ return 2; }} }},
        None => {{ return 2; }},
    }}
    if advance(&advanced, &advanced_hash, &validators, &start, &mid, &mid_hash,
        &cert, &first, 100, 2).is_some() ||
       advance(&initial, &wrong, &validators, &start, &mid, &mid_hash,
        &cert, &first, 100, 2).is_some() ||
       advance(&initial, &initial_hash, &validators, &start, &mid, &wrong,
        &cert, &first, 100, 2).is_some() ||
       advance(&initial, &initial_hash, &validators, &start, &mid, &mid_hash,
        &cert, &first, 99, 2).is_some() ||
       advance(&initial, &initial_hash, &validators, &start, &mid, &mid_hash,
        &cert, &first, 100, 0).is_some() {{ return 3; }}
    let wrong_epoch = make_wrong_epoch(); let wrong_activation = make_wrong_activation();
    let wrong_chain = make_wrong_chain(); let fixed_domain = make_fixed_domain();
    if advance(&initial, &initial_hash, &validators, &start, &mid, &mid_hash,
        &wrong_epoch, &first, 100, 2).is_some() ||
       advance(&initial, &initial_hash, &validators, &start, &mid, &mid_hash,
        &wrong_activation, &first, 100, 2).is_some() ||
       advance(&initial, &initial_hash, &validators, &start, &mid, &mid_hash,
        &wrong_chain, &first, 100, 2).is_some() ||
       advance(&initial, &initial_hash, &validators, &start, &mid, &mid_hash,
        &fixed_domain, &first, 100, 2).is_some() {{ return 4; }}
    let mut corrupt = make_first(); corrupt[184] = corrupt[184] ^ 1u8;
    if advance(&initial, &initial_hash, &validators, &start, &mid, &mid_hash,
        &cert, &corrupt, 100, 2).is_some() {{ return 5; }}
    let mut truncated = make_first(); truncated.pop();
    if advance(&initial, &initial_hash, &validators, &start, &mid, &mid_hash,
        &cert, &truncated, 100, 2).is_some() {{ return 6; }}
    let multi = make_multi_validators(); let multi_state = make_multi_state();
    let multi_cert = make_multi_cert(); let invalid = make_invalid_validators();
    let invalid_state = make_invalid_state(); let invalid_cert = make_invalid_cert();
    let multi_result = advance(&multi_state, &multi_state_hash, &multi, &start, &mid,
        &mid_hash, &multi_cert, &first, 100, 2);
    if multi_result.is_none() {{ return 7; }}
    let mut short: Vec<u8> = Vec::new(); let mut i: usize = 0;
    while i < 130 {{ short.push(multi_cert[i]); i = i + 1; }}
    let mut duplicate = make_multi_cert(); duplicate[65] = duplicate[0];
    if advance(&multi_state, &multi_state_hash, &multi, &start, &mid, &mid_hash,
        &short, &first, 100, 2).is_some() ||
       advance(&multi_state, &multi_state_hash, &multi, &start, &mid, &mid_hash,
        &duplicate, &first, 100, 2).is_some() ||
       advance(&invalid_state, &invalid_state_hash, &invalid, &start, &mid, &mid_hash,
        &invalid_cert, &first, 100, 2).is_some() {{ return 8; }}
    let pending = make_pending();
    if advance(&pending, &pending_hash, &validators, &start, &mid, &mid_hash,
        &cert, &first, 100, 2).is_some() ||
       advance(&initial, &initial_hash, &multi, &start, &mid, &mid_hash,
        &cert, &first, 100, 2).is_some() {{ return 9; }}
    let target: [u32; 8] = [0u32; 8];
    if native_chain::chain_validator_state_advance_finality(&initial, &initial_hash, 77,
        &validators, &start, &mid, &mid_hash, &cert, &first, &target, 100, 200, 2).is_some() {{
        return 10;
    }}
    let mut oversized: Vec<u8> = Vec::new();
    i = 0;
    while i < 216 * 257 {{ oversized.push(0u8); i = i + 1; }}
    if advance(&initial, &initial_hash, &validators, &start, &mid, &mid_hash,
        &cert, &oversized, 100, 2).is_some() {{ return 11; }}
    let conflict = make_conflict(); let conflict_cert = make_conflict_cert();
    if advance(&initial, &initial_hash, &validators, &start, &conflict, &conflict_hash,
        &conflict_cert, &first, 100, 2).is_some() {{ return 9; }}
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
    print("Epoch finality advancement checks passed")


if __name__ == "__main__":
    main()
