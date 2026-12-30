#!/usr/bin/env python3
"""Check atomic multi-block replay against independent signed wire fixtures."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words

# RFC 8032 test keys. Signatures for the transfer payloads were independently
# generated with OpenSSL via Python cryptography and are fixed here.
KEYS = [bytes.fromhex(s) for s in (
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
    "0000000000000000000000000000000000000000000000000000000000000000",
)]
SIGS = [bytes.fromhex(s) for s in (
    "fd1e5c7a971797dcbe6e4a1159fd43c917908be6abf74fd696eba9395f748d477"
    "4b1a296295c95c1b34a20e32b366b21d7f7e3428189165484d1af8d469c2e04",
    "e1408d0b1b08276cad928f67dff0925273478e0be6637ac00aa73b8834711d9a"
    "d74c0f0df9638015ae7a024dbb1d3a5df4b06da48db24359b523c4c9e73c720e",
)]


def root(balances, nonces):
    data = b"UBEL-STATE-v1\0" + struct.pack(">QQ", 77, len(balances))
    data += b"".join(struct.pack(">QQ", b, n) for b, n in zip(balances, nonces))
    return hashlib.sha256(data).digest()


def record(height, timestamp, nonce, parent, state, sender, recipient, tx_nonce, amount):
    return (struct.pack(">QQQ", height, timestamp, nonce) + parent + state
            + struct.pack(">QQQQ", sender, recipient, tx_nonce, amount)
            + KEYS[sender] + SIGS[sender])


def block_hash(height, timestamp, nonce, parent, state):
    data = (b"UBEL-BLOCK-v1\0" + struct.pack(">QQ", 77, height) + parent + state
            + struct.pack(">QQ", timestamp, nonce))
    return hashlib.sha256(data).digest()


def generate():
    genesis = bytes(range(32))
    r1 = root([75, 25, 0], [1, 0, 0])
    h1 = block_hash(1, 101, 123, genesis, r1)
    r2 = root([75, 15, 10], [1, 1, 0])
    h2 = block_hash(2, 102, 456, h1, r2)
    first = record(1, 101, 123, genesis, r1, 0, 1, 0, 25)
    second = record(2, 102, 456, h1, r2, 1, 2, 0, 10)
    assert len(first) == len(second) == 216
    return f"""
fn rejected(wire: &Vec<u8>, registry: &Vec<u8>) -> bool {{
    let mut b: Vec<u64> = Vec::new(); b.push(100); b.push(0); b.push(0);
    let mut n: Vec<u64> = Vec::new(); n.push(0); n.push(0); n.push(0);
    let mut head: [u32; 8] = {words(genesis)};
    let expected: [u32; 8] = {words(genesis)};
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_replay_ed25519(&mut b, &mut n, &mut head, 77, 0, 100,
        &target, registry, wire) {{
        Some(_) => {{ return false; }}, None => {{}},
    }}
    b.len() == 3 && n.len() == 3 && b[0] == 100 && b[1] == 0 && b[2] == 0 &&
    n[0] == 0 && n[1] == 0 && n[2] == 0 && native_ledger::ledger_equal(&head, &expected)
}}

fn main() -> i32 {{
    {vec("wire", [str(v)+"u8" for v in first+second], "u8")}
    {vec("registry", [str(v)+"u8" for v in b"".join(KEYS)], "u8")}
    let mut empty: Vec<u8> = Vec::new();
    if !rejected(&empty, &registry) {{ return 1; }}
    empty.push(0u8);
    if !rejected(&empty, &registry) {{ return 2; }}
    // Every byte of the independently generated parent and root must
    // participate in the decoded digest. A mutation must reject atomically.
    let mut byte_index: usize = 24;
    while byte_index < 88 {{
        let original = wire[byte_index];
        wire[byte_index] = original ^ 128u8;
        if !rejected(&wire, &registry) {{ return 20; }}
        wire[byte_index] = original;
        byte_index = byte_index + 1;
    }}
    // Corrupt fields in the second record after the first has been applied
    // to staged state. Each failure must leave all caller outputs intact.
    let mut positions: Vec<usize> = Vec::new();
    positions.push(216); positions.push(231); positions.push(328);
    positions.push(272); positions.push(304); positions.push(320);
    positions.push(336); positions.push(368);
    let mut i: usize = 0;
    while i < positions.len() {{
        let p = positions[i];
        let original = wire[p];
        wire[p] = original ^ 1u8;
        if p == 231 {{ wire[p] = 0u8; }}
        if !rejected(&wire, &registry) {{ return 3; }}
        wire[p] = original;
        i = i + 1;
    }}
    let mut wrong_registry: Vec<u8> = Vec::new();
    i = 0;
    while i < registry.len() {{
        let mut v = registry[i];
        if i == 32 {{ v = v ^ 1u8; }}
        wrong_registry.push(v); i = i + 1;
    }}
    if !rejected(&wire, &wrong_registry) {{ return 4; }}
    let mut reversed: Vec<u8> = Vec::new();
    let mut duplicate: Vec<u8> = Vec::new();
    i = 0;
    while i < 216 {{ reversed.push(wire[216+i]); duplicate.push(wire[i]); i = i + 1; }}
    i = 0;
    while i < 216 {{ reversed.push(wire[i]); duplicate.push(wire[i]); i = i + 1; }}
    if !rejected(&reversed, &registry) || !rejected(&duplicate, &registry) {{ return 5; }}
    let mut truncated: Vec<u8> = Vec::new();
    i = 0;
    while i < 431 {{ truncated.push(wire[i]); i = i + 1; }}
    if !rejected(&truncated, &registry) {{ return 10; }}
    let mut trailing: Vec<u8> = Vec::new();
    i = 0;
    while i < 432 {{ trailing.push(wire[i]); i = i + 1; }}
    trailing.push(0u8);
    if !rejected(&trailing, &registry) {{ return 11; }}
    let mut oversized: Vec<u8> = Vec::new();
    let mut block: usize = 0;
    while block < 65 {{
        i = 0;
        while i < 216 {{ oversized.push(wire[i]); i = i + 1; }}
        block = block + 1;
    }}
    if !rejected(&oversized, &registry) {{ return 6; }}
    let mut b: Vec<u64> = Vec::new(); b.push(100); b.push(0); b.push(0);
    let mut n: Vec<u64> = Vec::new(); n.push(0); n.push(0); n.push(0);
    let mut head: [u32; 8] = {words(genesis)};
    let expected: [u32; 8] = {words(h2)};
    let target: [u32; 8] = [4294967295u32; 8];
    match native_chain::chain_replay_ed25519(&mut b, &mut n, &mut head, 77, 0, 100,
        &target, &registry, &wire) {{
        Some(meta) => {{ if meta[0] != 2 || meta[1] != 102 {{ return 7; }} }},
        None => {{ return 8; }},
    }}
    if b.len() != 3 || n.len() != 3 || b[0] != 75 || b[1] != 15 || b[2] != 10 ||
       n[0] != 1 || n[1] != 1 || n[2] != 0 ||
       !native_ledger::ledger_equal(&head, &expected) {{ return 9; }}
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
        result = subprocess.run([str(binary)], timeout=120)
        if result.returncode:
            raise SystemExit(f"Replay check failed: {result.returncode}")
    print("Atomic Ed25519 replay checks passed")


if __name__ == "__main__":
    main()
