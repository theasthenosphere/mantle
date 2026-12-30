#!/usr/bin/env python3
"""Check bounded header work search against independent SHA-256 fixtures."""
import argparse
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import words

MAX_NONCE = 2**64 - 1
PARENT = bytes(range(32))
ROOT = bytes(reversed(range(32)))


def header_hash(nonce):
    return hashlib.sha256(b"UBEL-BLOCK-v1\0" + struct.pack(">QQ", 77, 2)
                          + PARENT + ROOT + struct.pack(">QQ", 102, nonce)).digest()


def generate():
    # Select an exact equality target whose first hit is the third nonce.
    start = next(n for n in range(1000) if header_hash(n+2) < min(header_hash(n), header_hash(n+1)))
    target = header_hash(start+2)
    zero = bytes(32)
    maximum = bytes([255]) * 32
    cases = [
        (start, 3, target, start+2),
        (start, 2, target, None),
        (start+2, 1, target, start+2),
        (MAX_NONCE, 2, zero, None),
        (MAX_NONCE, 1, header_hash(MAX_NONCE), MAX_NONCE),
        (0, 0, maximum, None),
        (0, 4097, maximum, None),
        (0, 4096, maximum, 0),
    ]
    functions = []
    for i, (nonce, attempts, goal, expected) in enumerate(cases):
        target_words = words(goal)
        expected_hash = words(header_hash(expected)) if expected is not None else "[123u32; 8]"
        match = (f"Some(n) => {{ if n != {expected}u64 {{ return false; }} }}, None => {{ return false; }}"
                 if expected is not None else "Some(_) => { return false; }, None => {},")
        functions.append(f"""fn case_{i}() -> bool {{
    let parent: [u32; 8] = {words(PARENT)};
    let root: [u32; 8] = {words(ROOT)};
    let target: [u32; 8] = {target_words};
    let expected_hash: [u32; 8] = {expected_hash};
    let mut output: [u32; 8] = [123u32; 8];
    match native_chain::chain_find_header_work(77, 2, &parent, &root, 102, &target,
            {nonce}u64, {attempts}, &mut output) {{
        {match}
    }}
    native_ledger::ledger_equal(&output, &expected_hash)
}}""")
    source = "\n".join(functions) + "\nfn main() -> i32 {\n"
    source += "\n".join(f"if !case_{i}() {{ return {i+1}; }}" for i in range(len(cases)))
    return source + "\n0\n}\n"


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
            raise SystemExit(f"Header work check failed: {result.returncode}")
    print("Bounded header work checks passed")


if __name__ == "__main__":
    main()
