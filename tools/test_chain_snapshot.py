#!/usr/bin/env python3
"""Check canonical account-registry snapshots against independent wire fixtures."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words


def generate():
    head = bytes(range(32))
    registry = bytes(range(64))
    checkpoint = (b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", 42, 9, 1000) + head
                  + struct.pack(">Q4Q", 2, 50, 7, 12, 8))
    snapshot = b"UBEL-SNAP-v1\0" + struct.pack(">Q", len(checkpoint)) + checkpoint + registry
    digest = hashlib.sha256(snapshot).digest()
    return f"""
fn rejected(data: &Vec<u8>, chain: u64, digest: &[u32; 8]) -> bool {{
    let mut head: [u32; 8] = [123u32; 8];
    let sentinel: [u32; 8] = [123u32; 8];
    let mut b: Vec<u64> = Vec::new();
    let mut n: Vec<u64> = Vec::new();
    let mut r: Vec<u8> = Vec::new();
    match native_chain::chain_snapshot_load(data, chain, digest, &mut head, &mut b, &mut n, &mut r) {{
        Some(_) => {{ return false; }}, None => {{}},
    }}
    b.len() == 0 && n.len() == 0 && r.len() == 0 && native_ledger::ledger_equal(&head, &sentinel)
}}

fn main() -> i32 {{
    {vec("wire", [str(v)+"u8" for v in snapshot], "u8")}
    {vec("registry", [str(v)+"u8" for v in registry], "u8")}
    {vec("balances", ["50u64", "12u64"], "u64")}
    {vec("nonces", ["7u64", "8u64"], "u64")}
    let head: [u32; 8] = {words(head)};
    let digest: [u32; 8] = {words(digest)};
    let wrong: [u32; 8] = [0u32; 8];
    match native_chain::chain_snapshot_encode(42, 9, 1000, &head, &balances, &nonces, &registry) {{
        Some(encoded) => {{
            if encoded.len() != wire.len() {{ return 1; }}
            let mut i: usize = 0;
            while i < wire.len() {{ if encoded[i] != wire[i] {{ return 2; }} i = i + 1; }}
        }},
        None => {{ return 3; }},
    }}
    let mut short_registry: Vec<u8> = Vec::new();
    let mut i: usize = 0;
    while i < 63 {{ short_registry.push(registry[i]); i = i + 1; }}
    match native_chain::chain_snapshot_encode(42, 9, 1000, &head, &balances, &nonces, &short_registry) {{
        Some(_) => {{ return 4; }}, None => {{}},
    }}
    if !rejected(&wire, 43, &digest) || !rejected(&wire, 42, &wrong) {{ return 5; }}
    let mut positions: Vec<usize> = Vec::new();
    positions.push(0); positions.push(13); positions.push(34); positions.push(50);
    positions.push(90); positions.push(98); positions.push(wire.len()-1);
    i = 0;
    while i < positions.len() {{
        let p = positions[i];
        let original = wire[p];
        wire[p] = original ^ 1u8;
        if !rejected(&wire, 42, &digest) {{ return 6; }}
        // Even an authenticated malformed length must be rejected.
        if p == 13 || p == 90 {{
            let malformed = native_ledger::sha256(&wire);
            if !rejected(&wire, 42, &malformed) {{ return 7; }}
        }}
        wire[p] = original;
        i = i + 1;
    }}
    wire.push(0u8);
    let trailing = native_ledger::sha256(&wire);
    if !rejected(&wire, 42, &trailing) {{ return 8; }}
    let mut trimmed: Vec<u8> = Vec::new();
    i = 0;
    while i < 97 {{ trimmed.push(wire[i]); i = i + 1; }}
    let truncated = native_ledger::sha256(&trimmed);
    if !rejected(&trimmed, 42, &truncated) {{ return 9; }}
    // Reconstruct the exact snapshot after the trailing-byte test.
    let mut valid: Vec<u8> = Vec::new();
    i = 0;
    while i + 1 < wire.len() {{ valid.push(wire[i]); i = i + 1; }}
    let mut out_head: [u32; 8] = [123u32; 8];
    let mut out_b: Vec<u64> = Vec::new();
    let mut out_n: Vec<u64> = Vec::new();
    let mut out_r: Vec<u8> = Vec::new();
    match native_chain::chain_snapshot_load(&valid, 42, &digest, &mut out_head, &mut out_b, &mut out_n, &mut out_r) {{
        Some(meta) => {{ if meta[0] != 9 || meta[1] != 1000 {{ return 10; }} }},
        None => {{ return 11; }},
    }}
    if !native_ledger::ledger_equal(&head, &out_head) || out_b.len() != 2 || out_n.len() != 2 ||
       out_b[0] != 50 || out_b[1] != 12 || out_n[0] != 7 || out_n[1] != 8 || out_r.len() != 64 {{ return 12; }}
    i = 0;
    while i < 64 {{ if out_r[i] != registry[i] {{ return 13; }} i = i + 1; }}
    match native_chain::chain_snapshot_load(&valid, 42, &digest, &mut out_head, &mut out_b, &mut out_n, &mut out_r) {{
        Some(_) => {{ return 14; }}, None => {{}},
    }}
    if !native_ledger::ledger_equal(&head, &out_head) || out_b.len() != 2 || out_n.len() != 2 ||
       out_r.len() != 64 || out_b[0] != 50 || out_n[0] != 7 || out_r[63] != registry[63] {{ return 15; }}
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
            raise SystemExit(f"Snapshot check failed: {result.returncode}")
    print("Snapshot checks passed")


if __name__ == "__main__":
    main()
