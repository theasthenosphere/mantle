#!/usr/bin/env python3
"""Check registered linked block application with independent Ed25519 header and transfer fixtures."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words


def generate():
    parent = bytes(range(32))
    # RFC 8032 test key 1. Signature for the canonical transfer payload was
    # generated independently with OpenSSL via Python cryptography.
    key = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    signature = bytes.fromhex(
        "fd1e5c7a971797dcbe6e4a1159fd43c917908be6abf74fd696eba9395f748d477"
        "4b1a296295c95c1b34a20e32b366b21d7f7e3428189165484d1af8d469c2e04")
    root = hashlib.sha256(b"UBEL-STATE-v1\0" + struct.pack(">QQ4Q", 77, 2, 75, 1, 25, 0)).digest()
    head = hashlib.sha256(b"UBEL-BLOCK-v1\0" + struct.pack(">QQ", 77, 1) + parent + root
                          + struct.pack(">QQ", 101, 123)).digest()
    return f"""
fn unchanged(b: &Vec<u64>, n: &Vec<u64>) -> bool {{
    b.len() == 2 && n.len() == 2 && b[0] == 100 && b[1] == 0 && n[0] == 0 && n[1] == 0
}}

fn main() -> i32 {{
    {vec("key", [str(v)+"u8" for v in key], "u8")}
    {vec("b", ["100u64", "0u64"], "u64")}
    {vec("n", ["0u64", "0u64"], "u64")}
    let parent: [u32; 8] = {words(parent)};
    let root: [u32; 8] = {words(root)};
    {vec("signature", [str(v)+"u8" for v in signature], "u8")}
    {vec("bad_signature", [str(v)+"u8" for v in bytes([signature[0] ^ 1])+signature[1:]], "u8")}
    let mut registry: Vec<u8> = Vec::new();
    let mut ri: usize = 0;
    while ri < 32 {{ registry.push(key[ri]); ri = ri + 1; }}
    ri = 0;
    while ri < 32 {{ registry.push(0u8); ri = ri + 1; }}
    let mut wrong_registry: Vec<u8> = Vec::new();
    let mut short_registry: Vec<u8> = Vec::new();
    ri = 0;
    while ri < 64 {{
        if ri == 0 {{ wrong_registry.push(key[0] ^ 1u8); }}
        else if ri < 32 {{ wrong_registry.push(key[ri]); }}
        else {{ wrong_registry.push(0u8); }}
        if ri < 63 {{ short_registry.push(registry[ri]); }}
        ri = ri + 1;
    }}
    let mut short_key: Vec<u8> = Vec::new();
    ri = 0;
    while ri < 31 {{ short_key.push(key[ri]); ri = ri + 1; }}
    let expected_head: [u32; 8] = {words(head)};
    let target: [u32; 8] = [4294967295u32; 8];
    let zero: [u32; 8] = [0u32; 8];
    // A valid signature must still be rejected for an unregistered key.
    match native_chain::chain_apply_block_ed25519_registered(&mut b, &mut n, 77, 0, 100, &parent,
        1, 101, &parent, &root, 123, &target, 0, 1, 0, 25, &wrong_registry, &key, &signature) {{
        Some(_) => {{ return 14; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 15; }}
    match native_chain::chain_apply_block_ed25519_registered(&mut b, &mut n, 77, 0, 100, &parent,
        1, 101, &parent, &root, 123, &target, 0, 1, 0, 25, &short_registry, &key, &signature) {{
        Some(_) => {{ return 16; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 17; }}
    match native_chain::chain_apply_block_ed25519_registered(&mut b, &mut n, 77, 0, 100, &parent,
        1, 101, &parent, &root, 123, &target, 0, 1, 0, 25, &registry, &short_key, &signature) {{
        Some(_) => {{ return 18; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 19; }}
    match native_chain::chain_apply_block_ed25519_registered(&mut b, &mut n, 77, 0, 100, &parent,
        1, 101, &parent, &root, 123, &target, 2, 1, 0, 25, &registry, &key, &signature) {{
        Some(_) => {{ return 20; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 21; }}
    // A key registered to another account cannot authorize this sender.
    let mut swapped_registry: Vec<u8> = Vec::new();
    ri = 0;
    while ri < 32 {{ swapped_registry.push(0u8); ri = ri + 1; }}
    ri = 0;
    while ri < 32 {{ swapped_registry.push(key[ri]); ri = ri + 1; }}
    match native_chain::chain_apply_block_ed25519_registered(&mut b, &mut n, 77, 0, 100, &parent,
        1, 101, &parent, &root, 123, &target, 0, 1, 0, 25, &swapped_registry, &key, &signature) {{
        Some(_) => {{ return 22; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 23; }}
    let mut candidate: [u32; 8] = {words(parent)};
    let mut i: usize = 0;
    while i < 8 {{
        candidate[i] = parent[i] ^ 1u32;
        match native_chain::chain_apply_block_ed25519_registered(&mut b, &mut n, 77, 0, 100, &parent,
            1, 101, &candidate, &root, 123, &target, 0, 1, 0, 25, &registry, &key, &signature) {{
            Some(_) => {{ return 1; }}, None => {{}},
        }}
        if !unchanged(&b, &n) {{ return 2; }}
        candidate[i] = parent[i];
        i = i + 1;
    }}
    match native_chain::chain_apply_block_ed25519_registered(&mut b, &mut n, 77, 0, 100, &parent,
        1, 101, &candidate, &zero, 123, &target, 0, 1, 0, 25, &registry, &key, &signature) {{
        Some(_) => {{ return 3; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 4; }}
    match native_chain::chain_apply_block_ed25519_registered(&mut b, &mut n, 77, 0, 100, &parent,
        1, 101, &candidate, &root, 123, &zero, 0, 1, 0, 25, &registry, &key, &signature) {{
        Some(_) => {{ return 5; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 6; }}
    match native_chain::chain_apply_block_ed25519_registered(&mut b, &mut n, 77, 0, 100, &parent,
        1, 101, &candidate, &root, 123, &target, 0, 1, 0, 25, &registry, &key, &bad_signature) {{
        Some(_) => {{ return 7; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 8; }}
    match native_chain::chain_apply_block_ed25519_registered(&mut b, &mut n, 77, 0, 100, &parent,
        1, 100, &candidate, &root, 123, &target, 0, 1, 0, 25, &registry, &key, &signature) {{
        Some(_) => {{ return 9; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 10; }}
    match native_chain::chain_apply_block_ed25519_registered(&mut b, &mut n, 77, 0, 100, &parent,
        1, 101, &candidate, &root, 123, &target, 0, 1, 0, 25, &registry, &key, &signature) {{
        Some(h) => {{ if !native_ledger::ledger_equal(&h, &expected_head) {{ return 11; }} }},
        None => {{ return 12; }},
    }}
    if b.len() != 2 || n.len() != 2 || b[0] != 75 || b[1] != 25 ||
       n[0] != 1 || n[1] != 0 {{ return 13; }}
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
        result = subprocess.run([str(binary)], timeout=60)
        if result.returncode:
            raise SystemExit(f"Registered block check failed: {result.returncode}")
    print("Registered block checks passed")


if __name__ == "__main__":
    main()
