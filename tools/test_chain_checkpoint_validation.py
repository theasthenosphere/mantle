#!/usr/bin/env python3
"""Exercise checkpoint validation with independently encoded wire fixtures."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words


def checkpoint(chain, height, timestamp, head, accounts):
    return (b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", chain, height, timestamp)
            + head + struct.pack(">Q", len(accounts))
            + b"".join(struct.pack(">QQ", *account) for account in accounts))


def generate():
    head = bytes(range(32))
    maximum = 2**64 - 1
    fixture = checkpoint(42, maximum, 0, head, [(maximum, 0), (0, maximum)])
    empty = checkpoint(42, 0, maximum, head, [])
    digest = words(hashlib.sha256(fixture).digest())
    empty_digest = words(hashlib.sha256(empty).digest())
    # Distinct bytes in every word expose wrong endianness or shift widths.
    accounts = [(int.from_bytes(bytes((i * 29 + j * 17) % 256 for j in range(8)), "big"),
                 int.from_bytes(bytes((255 - i * 13 - j * 19) % 256 for j in range(8)), "big"))
                for i in range(12)]
    patterned = checkpoint(42, 0x0123456789abcdef, 0xfedcba9876543210, head, accounts)
    patterned_hash = words(hashlib.sha256(patterned).digest())
    patterned_checks = " || ".join(
        f"pb[{i}] != {b}u64 || pn[{i}] != {n}u64" for i, (b, n) in enumerate(accounts))
    extra = f"""
    {vec("pattern", list(patterned), "u8")}
    let pattern_digest: [u32; 8] = {patterned_hash};
    let mut ph: [u32; 8] = [0u32; 8];
    let mut pb: Vec<u64> = Vec::new();
    let mut pn: Vec<u64> = Vec::new();
    match native_chain::chain_checkpoint_load(&pattern, 42, &pattern_digest, &mut ph, &mut pb, &mut pn) {{
        Some(meta) => {{ if meta[0] != 81985529216486895u64 || meta[1] != 18364758544493064720u64 {{ return 17; }} }},
        None => {{ return 18; }},
    }}
    if pb.len() != 12 || pn.len() != 12 || {patterned_checks} {{ return 19; }}
"""
    return f"""
fn rejected(data: &Vec<u8>, chain: u64, digest: &[u32; 8]) -> bool {{
    let mut head: [u32; 8] = [123u32; 8];
    let sentinel: [u32; 8] = [123u32; 8];
    let mut balances: Vec<u64> = Vec::new();
    let mut nonces: Vec<u64> = Vec::new();
    match native_chain::chain_checkpoint_load(data, chain, digest, &mut head, &mut balances, &mut nonces) {{
        Some(_) => {{ return false; }}, None => {{}},
    }}
    balances.len() == 0 && nonces.len() == 0 && native_ledger::ledger_equal(&head, &sentinel)
}}

fn main() -> i32 {{
    {vec("data", list(fixture), "u8")}
    {vec("empty", list(empty), "u8")}
    let trusted: [u32; 8] = {digest};
    let trusted_empty: [u32; 8] = {empty_digest};
    if !rejected(&data, 43, &trusted) {{ return 1; }}
    let wrong: [u32; 8] = [0u32; 8];
    if !rejected(&data, 42, &wrong) {{ return 2; }}

    // Authenticate malformed bytes to reach structural validation.
    let mut i: usize = 0;
    while i < 13 {{
        let original = data[i];
        data[i] = 0u8;
        if original != 0u8 {{
            let authenticated = native_ledger::sha256(&data);
            if !rejected(&data, 42, &authenticated) {{ return 3; }}
        }}
        data[i] = original;
        i = i + 1;
    }}
    data[69] = 1u8;
    let oversized = native_ledger::sha256(&data);
    if !rejected(&data, 42, &oversized) {{ return 4; }}
    data[69] = 0u8;
    data[76] = 1u8;
    let wrong_count = native_ledger::sha256(&data);
    if !rejected(&data, 42, &wrong_count) {{ return 5; }}
    data[76] = 2u8;
    data.push(0u8);
    let trailing = native_ledger::sha256(&data);
    if !rejected(&data, 42, &trailing) {{ return 6; }}
    let mut short: Vec<u8> = Vec::new();
    i = 0;
    while i < 76 {{ short.push(data[i]); i = i + 1; }}
    let truncated = native_ledger::sha256(&short);
    if !rejected(&short, 42, &truncated) {{ return 7; }}
    let mut partial: Vec<u8> = Vec::new();
    i = 0;
    while i < 108 {{ partial.push(data[i]); i = i + 1; }}
    let partial_hash = native_ledger::sha256(&partial);
    if !rejected(&partial, 42, &partial_hash) {{ return 8; }}

    let mut head: [u32; 8] = [0u32; 8];
    let expected_head: [u32; 8] = {words(head)};
    let mut balances: Vec<u64> = Vec::new();
    let mut nonces: Vec<u64> = Vec::new();
    match native_chain::chain_checkpoint_load(&empty, 42, &trusted_empty, &mut head, &mut balances, &mut nonces) {{
        Some(meta) => {{ if meta[0] != 0u64 || meta[1] != {maximum}u64 {{ return 9; }} }},
        None => {{ return 10; }},
    }}
    if !native_ledger::ledger_equal(&head, &expected_head) || balances.len() != 0 || nonces.len() != 0 {{ return 11; }}
    {vec("valid", list(fixture), "u8")}
    match native_chain::chain_checkpoint_load(&valid, 42, &trusted, &mut head, &mut balances, &mut nonces) {{
        Some(meta) => {{ if meta[0] != {maximum}u64 || meta[1] != 0u64 {{ return 12; }} }},
        None => {{ return 13; }},
    }}
    if balances.len() != 2 || nonces.len() != 2 || balances[0] != {maximum}u64 ||
       balances[1] != 0u64 || nonces[0] != 0u64 || nonces[1] != {maximum}u64 ||
       !native_ledger::ledger_equal(&head, &expected_head) {{ return 14; }}
    let sentinel: [u32; 8] = [123u32; 8];
    head = sentinel;
    match native_chain::chain_checkpoint_load(&valid, 42, &trusted, &mut head, &mut balances, &mut nonces) {{
        Some(_) => {{ return 15; }}, None => {{}},
    }}
    if !native_ledger::ledger_equal(&head, &sentinel) || balances.len() != 2 || nonces.len() != 2 ||
       balances[0] != {maximum}u64 || nonces[1] != {maximum}u64 {{ return 16; }}
    {extra}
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
            raise SystemExit(f"Checkpoint validation failed at check {result.returncode}")
    print("Checkpoint validation passed")


if __name__ == "__main__":
    main()
