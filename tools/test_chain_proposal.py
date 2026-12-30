#!/usr/bin/env python3
"""Check signed proposal construction against an independent replay fixture."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words
from test_chain_replay_ed25519 import KEYS, SIGS, record, root


def generate():
    parent = bytes(range(32))
    state_root = root([75, 25, 0], [1, 0, 0])
    expected = record(1, 101, 123, parent, state_root, 0, 1, 0, 25)
    return f"""
fn main() -> i32 {{
    {vec("b", ["100u64", "0u64", "0u64"], "u64")}
    {vec("n", ["0u64", "0u64", "0u64"], "u64")}
    {vec("registry", [str(v)+"u8" for v in b"".join(KEYS)], "u8")}
    {vec("key", [str(v)+"u8" for v in KEYS[0]], "u8")}
    {vec("signature", [str(v)+"u8" for v in SIGS[0]], "u8")}
    {vec("expected", [str(v)+"u8" for v in expected], "u8")}
    let parent: [u32; 8] = {words(parent)};
    let target: [u32; 8] = [4294967295u32; 8];
    let zero: [u32; 8] = [0u32; 8];
    match native_chain::chain_propose_ed25519(&b, &n, 77, 0, 100, &parent, 101,
            &target, 0, 1, 0, 25, &registry, &key, &signature, 123, 1) {{
        Some(proposal) => {{
            if proposal.len() != 216 {{ return 1; }}
            let mut i: usize = 0;
            while i < 216 {{ if proposal[i] != expected[i] {{ return 2; }} i = i + 1; }}
            let mut replay_b: Vec<u64> = Vec::new();
            let mut replay_n: Vec<u64> = Vec::new();
            i = 0;
            while i < 3 {{ replay_b.push(b[i]); replay_n.push(n[i]); i = i + 1; }}
            let mut replay_head: [u32; 8] = {words(parent)};
            match native_chain::chain_replay_ed25519(&mut replay_b, &mut replay_n, &mut replay_head,
                    77, 0, 100, &target, &registry, &proposal) {{
                Some(meta) => {{ if meta[0] != 1 || meta[1] != 101 {{ return 3; }} }},
                None => {{ return 4; }},
            }}
            if replay_b[0] != 75 || replay_b[1] != 25 || replay_n[0] != 1 {{ return 5; }}
        }},
        None => {{ return 6; }},
    }}
    match native_chain::chain_propose_ed25519(&b, &n, 77, 18446744073709551615u64, 100,
            &parent, 101, &target, 0, 1, 0, 25, &registry, &key, &signature, 123, 1) {{
        Some(_) => {{ return 7; }}, None => {{}},
    }}
    match native_chain::chain_propose_ed25519(&b, &n, 77, 0, 100, &parent, 100,
            &target, 0, 1, 0, 25, &registry, &key, &signature, 123, 1) {{
        Some(_) => {{ return 8; }}, None => {{}},
    }}
    match native_chain::chain_propose_ed25519(&b, &n, 77, 0, 100, &parent, 101,
            &zero, 0, 1, 0, 25, &registry, &key, &signature, 18446744073709551615u64, 2) {{
        Some(_) => {{ return 9; }}, None => {{}},
    }}
    match native_chain::chain_propose_ed25519(&b, &n, 77, 0, 100, &parent, 101,
            &target, 0, 1, 0, 25, &registry, &key, &signature, 123, 4097) {{
        Some(_) => {{ return 10; }}, None => {{}},
    }}
    match native_chain::chain_propose_ed25519(&b, &n, 77, 0, 100, &parent, 101,
            &target, 0, 1, 0, 101, &registry, &key, &signature, 123, 1) {{
        Some(_) => {{ return 11; }}, None => {{}},
    }}
    signature[0] = signature[0] ^ 1u8;
    match native_chain::chain_propose_ed25519(&b, &n, 77, 0, 100, &parent, 101,
            &target, 0, 1, 0, 25, &registry, &key, &signature, 123, 1) {{
        Some(_) => {{ return 12; }}, None => {{}},
    }}
    signature[0] = signature[0] ^ 1u8;
    registry[0] = registry[0] ^ 1u8;
    match native_chain::chain_propose_ed25519(&b, &n, 77, 0, 100, &parent, 101,
            &target, 0, 1, 0, 25, &registry, &key, &signature, 123, 1) {{
        Some(_) => {{ return 13; }}, None => {{}},
    }}
    if b.len() != 3 || n.len() != 3 || b[0] != 100 || b[1] != 0 || b[2] != 0 ||
       n[0] != 0 || n[1] != 0 || n[2] != 0 {{ return 14; }}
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
            raise SystemExit(f"Proposal check failed: {result.returncode}")
    print("Signed proposal checks passed")


if __name__ == "__main__":
    main()
