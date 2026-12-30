#!/usr/bin/env python3
"""Check linked block application with independent RSA header and transfer fixtures."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle, ROOT
from test_native_modules import vec, words


def generate():
    parent = bytes(range(32))
    fixture = json.loads((ROOT / "ubeloer_primitives/native_crypto/rsa_vectors.json").read_text())
    modulus = bytes.fromhex(fixture["modulus"])
    signature = bytes.fromhex(fixture["transfer_signature"])
    root = hashlib.sha256(b"UBEL-STATE-v1\0" + struct.pack(">QQ4Q", 99, 2, 38, 8, 14, 0)).digest()
    head = hashlib.sha256(b"UBEL-BLOCK-v1\0" + struct.pack(">QQ", 99, 4) + parent + root
                          + struct.pack(">QQ", 101, 123)).digest()
    return f"""
fn unchanged(b: &Vec<u64>, n: &Vec<u64>) -> bool {{
    b.len() == 2 && n.len() == 2 && b[0] == 50 && b[1] == 2 && n[0] == 7 && n[1] == 0
}}

fn main() -> i32 {{
    {vec("modulus", [str(v)+"u8" for v in modulus], "u8")}
    {vec("signature", [str(v)+"u8" for v in signature], "u8")}
    {vec("bad_signature", [str(v)+"u8" for v in bytes([signature[0] ^ 1])+signature[1:]], "u8")}
    {vec("b", ["50u64", "2u64"], "u64")}
    {vec("n", ["7u64", "0u64"], "u64")}
    let parent: [u32; 8] = {words(parent)};
    let root: [u32; 8] = {words(root)};
    let expected_head: [u32; 8] = {words(head)};
    let target: [u32; 8] = [4294967295u32; 8];
    let zero: [u32; 8] = [0u32; 8];
    let mut candidate: [u32; 8] = {words(parent)};
    let mut i: usize = 0;
    while i < 8 {{
        candidate[i] = parent[i] ^ 1u32;
        match native_chain::chain_apply_block_rsa_linked(&mut b, &mut n, 99, 3, 100, &parent,
            4, 101, &candidate, &root, 123, &target, 0, 1, 7, 12, &modulus, &signature) {{
            Some(_) => {{ return 1; }}, None => {{}},
        }}
        if !unchanged(&b, &n) {{ return 2; }}
        candidate[i] = parent[i];
        i = i + 1;
    }}
    match native_chain::chain_apply_block_rsa_linked(&mut b, &mut n, 99, 3, 100, &parent,
        4, 101, &candidate, &zero, 123, &target, 0, 1, 7, 12, &modulus, &signature) {{
        Some(_) => {{ return 3; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 4; }}
    match native_chain::chain_apply_block_rsa_linked(&mut b, &mut n, 99, 3, 100, &parent,
        4, 101, &candidate, &root, 123, &zero, 0, 1, 7, 12, &modulus, &signature) {{
        Some(_) => {{ return 5; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 6; }}
    match native_chain::chain_apply_block_rsa_linked(&mut b, &mut n, 99, 3, 100, &parent,
        4, 101, &candidate, &root, 123, &target, 0, 1, 7, 12, &modulus, &bad_signature) {{
        Some(_) => {{ return 7; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 8; }}
    match native_chain::chain_apply_block_rsa_linked(&mut b, &mut n, 99, 3, 100, &parent,
        4, 100, &candidate, &root, 123, &target, 0, 1, 7, 12, &modulus, &signature) {{
        Some(_) => {{ return 9; }}, None => {{}},
    }}
    if !unchanged(&b, &n) {{ return 10; }}
    match native_chain::chain_apply_block_rsa_linked(&mut b, &mut n, 99, 3, 100, &parent,
        4, 101, &candidate, &root, 123, &target, 0, 1, 7, 12, &modulus, &signature) {{
        Some(h) => {{ if !native_ledger::ledger_equal(&h, &expected_head) {{ return 11; }} }},
        None => {{ return 12; }},
    }}
    if b.len() != 2 || n.len() != 2 || b[0] != 38 || b[1] != 14 ||
       n[0] != 8 || n[1] != 0 {{ return 13; }}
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
            raise SystemExit(f"Linked block check failed: {result.returncode}")
    print("Linked block checks passed")


if __name__ == "__main__":
    main()
