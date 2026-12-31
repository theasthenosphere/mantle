#!/usr/bin/env python3
"""Independent affine Ed25519 oracle for fixed-set finality certificates."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_snapshot_range import digest, snapshot
from test_native_modules import words

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
IDENTITY = (0, 1)


def add(a, b):
    x, y = a
    u, v = b
    t = D * x * u * y * v % P
    return ((x*v + y*u) * pow(1+t, -1, P) % P,
            (y*v + x*u) * pow(1-t, -1, P) % P)


def mul(point, scalar):
    result = IDENTITY
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


def recover_x(y):
    x2 = (y*y - 1) * pow(D*y*y + 1, -1, P) % P
    x = pow(x2, (P+3)//8, P)
    if x*x % P != x2:
        x = x * pow(2, (P-1)//4, P) % P
    if x*x % P != x2:
        raise ValueError("not on curve")
    return P-x if x & 1 else x


BY = 4 * pow(5, -1, P) % P
BASE = (recover_x(BY), BY)


def pack(point):
    x, y = point
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def key(seed):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a = (a & ((1 << 254)-8)) | (1 << 254)
    return pack(mul(BASE, a))


def sign(seed, message):
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254)-8)) | (1 << 254)
    public = pack(mul(BASE, a))
    r = int.from_bytes(hashlib.sha512(h[32:] + message).digest(), "little") % L
    encoded = pack(mul(BASE, r))
    k = int.from_bytes(hashlib.sha512(encoded + public + message).digest(), "little") % L
    return encoded + ((r + k*a) % L).to_bytes(32, "little")


def set_digest(chain, keys):
    return digest(b"UBEL-VALSET-v1\0" + struct.pack(">QQ", chain, len(keys)) + b"".join(keys))


def vote(chain, height, snap, validators):
    return b"UBEL-FINAL-v1\0" + struct.pack(">QQ", chain, height) + snap + validators


def declarations(name, data):
    padded = data + bytes((-len(data)) % 8)
    values = struct.unpack("<" + "Q" * (len(padded)//8), padded)
    writes = "\n".join(f"append_word(&mut padded, {v}u64);" for v in values)
    return f"""fn make_{name}() -> Vec<u8> {{
    let mut padded: Vec<u8> = Vec::new();
    {writes}
    let mut result: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < {len(data)} {{ result.push(padded[i]); i = i + 1; }}
    result
}}"""


def generate():
    # Check the independent implementation against RFC 8032 test vector 1.
    seed0 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    assert key(seed0).hex() == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    assert sign(seed0, b"").hex() == (
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    seeds = [seed0] + [bytes([n])*32 for n in (1, 2, 3)]
    pairs = sorted((key(seed), seed) for seed in seeds)
    keys = [p[0] for p in pairs]
    registry = b"".join(keys)
    snap = snapshot(9, 100, bytes(range(32)), [100], [0], keys[0])
    sh = digest(snap)
    vd = set_digest(77, keys)

    def certificate(message, validators=pairs, indices=(0, 1, 2)):
        return b"".join(bytes([i]) + sign(validators[i][1], message) for i in indices)

    message = vote(77, 9, sh, vd)
    cert = certificate(message)
    wrong_chain = certificate(vote(78, 9, sh, vd))
    wrong_height = certificate(vote(77, 10, sh, vd))
    wrong_snapshot = certificate(vote(77, 9, bytes(32), vd))
    wrong_set = certificate(vote(77, 9, sh, bytes(32)))
    # Adding the order-two point to a valid public key produces a
    # canonical mixed-order point, outside the prime-order subgroup.
    x, y = mul(BASE, 12345)
    mixed = pack(add((x, y), (0, P-1)))
    valid_point = pack(mul(BASE, 12345))
    assert mul((x, y), L) == IDENTITY
    assert mixed != valid_point and mul(add((x, y), (0, P-1)), L) != IDENTITY
    invalid_keys = [pack(IDENTITY), pack((0, P-1)), pack((recover_x(0), 0)),
                    mixed, P.to_bytes(32, "little"),
                    (1 | (1 << 255)).to_bytes(32, "little")]
    # A nonvoting invalid key must reject the whole validator set even when
    # three valid members have signed the corresponding set digest.
    badsets = []
    for bad in (invalid_keys[0], mixed):
        badkeys = sorted(keys[:3] + [bad])
        bvd = set_digest(77, badkeys)
        votes = b"".join(bytes([badkeys.index(pub)]) + sign(seed, vote(77, 9, sh, bvd))
                         for pub, seed in pairs[:3])
        badsets.append((b"".join(badkeys), bvd, votes))
    malleable = bytearray(cert)
    scalar = int.from_bytes(malleable[33:65], "little") + L
    malleable[33:65] = scalar.to_bytes(32, "little")
    data = dict(snap=snap, validators=registry, cert=cert, wrong_chain=wrong_chain,
                wrong_height=wrong_height, wrong_snapshot=wrong_snapshot, wrong_set=wrong_set,
                malleable=bytes(malleable), valid_point=valid_point,
                invalid_keys=b"".join(invalid_keys))
    for i, (ks, h, votes) in enumerate(badsets):
        data.update({f"badkeys{i}": ks, f"badvotes{i}": votes, f"badhash{i}": h})
    helpers = "\n".join(declarations(n, d) for n, d in data.items())
    return f"""
fn append_word(out: &mut Vec<u8>, word: u64) {{
    let mut i: usize = 0;
    while i < 8 {{ out.push(((word >> (8*i)) & 255) as u8); i = i + 1; }}
}}
{helpers}
fn main() -> i32 {{
    let snap = make_snap();
    let validators = make_validators();
    let mut cert = make_cert();
    let sh: [u32; 8] = {words(sh)};
    let vd: [u32; 8] = {words(vd)};
    let wrong: [u32; 8] = [0u32; 8];
    match native_chain::chain_finality_validator_digest(77, &validators) {{
        Some(h) => {{ if !native_ledger::ledger_equal(&h, &vd) {{ return 1; }} }},
        None => {{ return 1; }},
    }}
    if !native_chain::chain_snapshot_finality_certificate_valid(
        &snap, &sh, 77, &validators, &vd, &cert) {{ return 2; }}
    if native_chain::chain_snapshot_finality_certificate_valid(
        &snap, &sh, 78, &validators, &vd, &cert) ||
       native_chain::chain_snapshot_finality_certificate_valid(
        &snap, &wrong, 77, &validators, &vd, &cert) ||
       native_chain::chain_snapshot_finality_certificate_valid(
        &snap, &sh, 77, &validators, &wrong, &cert) {{ return 3; }}
    // Reject duplicate/unsorted validator sets and malformed framing.
    let mut duplicate: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < 32 {{ duplicate.push(validators[i]); i = i + 1; }}
    i = 0;
    while i < 32 {{ duplicate.push(validators[i]); i = i + 1; }}
    let empty: Vec<u8> = Vec::new();
    if native_chain::chain_finality_validator_digest(77, &duplicate).is_some() ||
       native_chain::chain_finality_validator_digest(77, &empty).is_some() {{ return 11; }}
    let mut malformed = make_cert();
    malformed.push(0u8);
    if native_chain::chain_snapshot_finality_certificate_valid(
        &snap, &sh, 77, &validators, &vd, &malformed) {{ return 12; }}
    let mut short: Vec<u8> = Vec::new();
    i = 0;
    while i < 130 {{ short.push(cert[i]); i = i + 1; }}
    if native_chain::chain_snapshot_finality_certificate_valid(
        &snap, &sh, 77, &validators, &vd, &short) {{ return 4; }}
    cert[65] = cert[0];
    if native_chain::chain_snapshot_finality_certificate_valid(
        &snap, &sh, 77, &validators, &vd, &cert) {{ return 5; }}
    cert = make_cert();
    cert[0] = 3u8;
    if native_chain::chain_snapshot_finality_certificate_valid(
        &snap, &sh, 77, &validators, &vd, &cert) {{ return 6; }}
    let a = make_wrong_chain(); let b = make_wrong_height();
    let c = make_wrong_snapshot(); let d = make_wrong_set(); let e = make_malleable();
    if native_chain::chain_snapshot_finality_certificate_valid(&snap, &sh, 77, &validators, &vd, &a) ||
       native_chain::chain_snapshot_finality_certificate_valid(&snap, &sh, 77, &validators, &vd, &b) ||
       native_chain::chain_snapshot_finality_certificate_valid(&snap, &sh, 77, &validators, &vd, &c) ||
       native_chain::chain_snapshot_finality_certificate_valid(&snap, &sh, 77, &validators, &vd, &d) ||
       native_chain::chain_snapshot_finality_certificate_valid(&snap, &sh, 77, &validators, &vd, &e) {{
        return 7;
    }}
    let valid_point = make_valid_point();
    if !native_crypto::ed25519_public_key_prime_order(&valid_point) {{ return 8; }}
    let invalid = make_invalid_keys();
    i = 0;
    while i < invalid.len() {{
        let mut key: Vec<u8> = Vec::new();
        let mut j: usize = 0;
        while j < 32 {{ key.push(invalid[i+j]); j = j+1; }}
        if native_crypto::ed25519_public_key_prime_order(&key) {{ return 9; }}
        i = i + 32;
    }}
    let bad0 = make_badkeys0(); let votes0 = make_badvotes0();
    let h0: [u32; 8] = {words(badsets[0][1])};
    let bad1 = make_badkeys1(); let votes1 = make_badvotes1();
    let h1: [u32; 8] = {words(badsets[1][1])};
    if native_chain::chain_snapshot_finality_certificate_valid(&snap, &sh, 77, &bad0, &h0, &votes0) ||
       native_chain::chain_snapshot_finality_certificate_valid(&snap, &sh, 77, &bad1, &h1, &votes1) {{
        return 10;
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
    print("Finality certificate checks passed")


if __name__ == "__main__":
    main()
