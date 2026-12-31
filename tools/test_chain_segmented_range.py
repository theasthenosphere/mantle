#!/usr/bin/env python3
"""Verify 65 signed blocks across the native 64-record replay boundary.

The checked-in signatures were generated independently with OpenSSL through
Python cryptography. Regenerate with --regenerate-signatures (requires that
package). The normal test uses only the standard library and the seed compiler.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_chain_replay_ed25519 import block_hash, root
from test_chain_snapshot_range import digest, snapshot
from test_native_modules import vec, words

FIXTURE = Path(__file__).resolve().parent / "fixtures/chain_segmented_signatures.json"
COUNT = 65


def payload(nonce):
    return b"UBEL-XFER-v1\0" + b"".join(
        n.to_bytes(8, "big") for n in (77, 0, 1, nonce, 1))


def regenerate():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    keys = [Ed25519PrivateKey.from_private_bytes(bytes(range(32))),
            Ed25519PrivateKey.from_private_bytes(bytes(reversed(range(32))))]
    public = [k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex() for k in keys]
    signatures = [keys[0].sign(payload(i)).hex() for i in range(COUNT)]
    FIXTURE.write_text(json.dumps({"public_keys": public, "signatures": signatures}, indent=2) + "\n")


def oracle():
    data = json.loads(FIXTURE.read_text())
    keys = [bytes.fromhex(k) for k in data["public_keys"]]
    signatures = [bytes.fromhex(s) for s in data["signatures"]]
    assert len(keys) == 2 and all(len(k) == 32 for k in keys)
    assert len(signatures) == COUNT and all(len(s) == 64 for s in signatures)
    registry = b"".join(keys)
    parent = bytes(range(32))
    start = snapshot(0, 100, parent, [100, 0], [0, 0], registry)
    records = bytearray()
    for i, sig in enumerate(signatures):
        state = root([99-i, i+1], [i+1, 0])
        timestamp = 101 + i
        records += (b"".join(v.to_bytes(8, "big") for v in (i+1, timestamp, 0))
                    + parent + state + b"".join(v.to_bytes(8, "big") for v in (0, 1, i, 1))
                    + keys[0] + sig)
        parent = block_hash(i+1, timestamp, 0, parent, state)
    end = snapshot(COUNT, 100+COUNT, parent, [100-COUNT, COUNT], [COUNT, 0], registry)
    return start, bytes(records), end


def packed_vector(name, data):
    # Emit words to keep the generated program small enough for the seed.
    assert len(data) % 8 == 0
    words_ = [int.from_bytes(data[i:i+8], "little") for i in range(0, len(data), 8)]
    return (f"let mut {name}: Vec<u8> = Vec::new();\n" +
            "\n".join(f"append_word(&mut {name}, {w}u64);" for w in words_))


def generate():
    start, records, end = oracle()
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
fn live(start: &Vec<u8>, start_hash: &[u32; 8], records: &Vec<u8>,
    expected: &Vec<u8>, supply: u64, accept: bool) -> bool {{
    let mut head: [u32; 8] = [0u32; 8];
    let mut balances: Vec<u64> = Vec::new();
    let mut nonces: Vec<u64> = Vec::new();
    let mut registry: Vec<u8> = Vec::new();
    let base = match native_chain::chain_snapshot_load(start, 77, start_hash, &mut head,
        &mut balances, &mut nonces, &mut registry) {{
        Some(m) => m, None => {{ return false; }},
    }};
    let target: [u32; 8] = [4294967295u32; 8];
    let result = native_chain::chain_replay_segmented_supply_policy_ed25519(&mut balances,
        &mut nonces, &mut head, 77, base[0], base[1], &target, &registry, records, supply, 165, 1);
    let (height, timestamp) = match result {{
        Some(m) => {{
            if !accept || m[0] != 65 || m[1] != 165 {{ return false; }}
            (m[0], m[1])
        }},
        None => {{ if accept {{ return false; }} (base[0], base[1]) }},
    }};
    let encoded = match native_chain::chain_snapshot_encode(77, height, timestamp, &head,
        &balances, &nonces, &registry) {{
        Some(s) => s, None => {{ return false; }},
    }};
    if accept {{ same(&encoded, expected) }} else {{ same(&encoded, start) }}
}}
fn main() -> i32 {{
    {packed_vector("start", start + bytes((-len(start)) % 8))}
    // Remove padding by constructing the exact snapshot length.
    let mut exact: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < {len(start)} {{ exact.push(start[i]); i = i + 1; }}
    {packed_vector("records", records)}
    {vec("expected", [str(v) + "u8" for v in end], "u8")}
    let start_hash: [u32; 8] = {words(digest(start))};
    let end_hash: [u32; 8] = {words(digest(end))};
    let wrong: [u32; 8] = [0u32; 8];
    let target: [u32; 8] = [4294967295u32; 8];
    if !native_chain::chain_verify_snapshot_range_segmented_supply_policy_ed25519(
        &exact, &start_hash, &end_hash, 77, &target, &records, 100, 165, 1) {{ return 1; }}
    match native_chain::chain_snapshot_replay_segmented_supply_policy_ed25519(
        &exact, &start_hash, &end_hash, 77, &target, &records, 100, 165, 1) {{
        Some(snapshot) => {{ if !same(&snapshot, &expected) {{ return 7; }} }},
        None => {{ return 7; }},
    }}
    if !live(&exact, &start_hash, &records, &expected, 100, true) ||
       !live(&exact, &start_hash, &records, &expected, 99, false) {{ return 8; }}
    // The legacy API continues to reject a range longer than 64.
    if native_chain::chain_verify_snapshot_range_supply_policy_ed25519(
        &exact, &start_hash, &end_hash, 77, &target, &records, 100, 165, 1) {{ return 2; }}
    if native_chain::chain_verify_snapshot_range_segmented_supply_policy_ed25519(
        &exact, &wrong, &end_hash, 77, &target, &records, 100, 165, 1) ||
       native_chain::chain_verify_snapshot_range_segmented_supply_policy_ed25519(
        &exact, &start_hash, &end_hash, 78, &target, &records, 100, 165, 1) ||
       native_chain::chain_verify_snapshot_range_segmented_supply_policy_ed25519(
        &exact, &start_hash, &end_hash, 77, &target, &records, 99, 165, 1) ||
       native_chain::chain_verify_snapshot_range_segmented_supply_policy_ed25519(
        &exact, &start_hash, &end_hash, 77, &target, &records, 100, 165, 0) {{ return 3; }}
    // Endpoint and timestamp policy must also hold after the first batch.
    if native_chain::chain_snapshot_replay_segmented_supply_policy_ed25519(
        &exact, &start_hash, &wrong, 77, &target, &records, 100, 165, 1).is_some() ||
       native_chain::chain_verify_snapshot_range_segmented_supply_policy_ed25519(
        &exact, &start_hash, &end_hash, 77, &target, &records, 100, 164, 1) {{ return 6; }}
    // A bad signature in the second batch must reject the whole range.
    let p: usize = 216 * 64 + 152;
    records[p] = records[p] ^ 1u8;
    if native_chain::chain_snapshot_replay_segmented_supply_policy_ed25519(
        &exact, &start_hash, &end_hash, 77, &target, &records, 100, 165, 1).is_some() {{ return 4; }}
    if !live(&exact, &start_hash, &records, &expected, 100, false) {{ return 9; }}
    records[p] = records[p] ^ 1u8;
    records.push(0u8);
    if native_chain::chain_verify_snapshot_range_segmented_supply_policy_ed25519(
        &exact, &start_hash, &end_hash, 77, &target, &records, 100, 165, 1) {{ return 5; }}
    0
}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path)
    parser.add_argument("--regenerate-signatures", action="store_true")
    args = parser.parse_args()
    if args.regenerate_signatures:
        regenerate()
        return
    if not args.compiler:
        parser.error("--compiler is required")
    with tempfile.TemporaryDirectory() as tmp:
        source, binary = Path(tmp) / "test.ub", Path(tmp) / "test.elf"
        source.write_text(generate())
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=180)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=600)
    print("Segmented signed range checks passed (65 blocks)")


if __name__ == "__main__":
    main()
