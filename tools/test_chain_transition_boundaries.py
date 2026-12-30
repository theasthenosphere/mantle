#!/usr/bin/env python3
"""Check block transition boundary cases against independent wire/hash fixtures."""
import argparse
import hashlib
import hmac
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec, words

MAX = 2**64 - 1
KEY = bytes(range(32))
PARENT = bytes(range(32, 64))
CHAIN = 99


def state_root(balances, nonces):
    data = b"UBEL-STATE-v1\0" + struct.pack(">QQ", CHAIN, len(balances))
    data += b"".join(struct.pack(">QQ", b, n) for b, n in zip(balances, nonces))
    return hashlib.sha256(data).digest()


def tag_for(sender, recipient, nonce, amount):
    payload = b"UBEL-XFER-v1\0" + struct.pack(">5Q", CHAIN, sender, recipient, nonce, amount)
    return hmac.digest(KEY, payload, "sha256")


def header_hash(height, root, timestamp):
    data = (b"UBEL-BLOCK-v1\0" + struct.pack(">QQ", CHAIN, height) + PARENT + root
            + struct.pack(">QQ", timestamp, 123))
    return hashlib.sha256(data).digest()


def generate():
    # Every invalid case changes one condition from an otherwise valid transfer.
    base = dict(b=[7, MAX-7], n=[MAX-1, 0], previous_height=MAX-1,
                previous_timestamp=MAX-1, height=MAX, timestamp=MAX,
                sender=0, recipient=1, nonce=MAX-1, amount=7)
    changes = [
        ("valid_limits", {}, True),
        ("height_wrap", dict(previous_height=MAX, height=0), False),
        ("wrong_height", dict(height=MAX-1), False),
        ("equal_timestamp", dict(timestamp=MAX-1), False),
        ("older_timestamp", dict(timestamp=MAX-2), False),
        ("nonce_wrap", dict(n=[MAX, 0], nonce=MAX), False),
        ("stale_nonce", dict(nonce=MAX-2), False),
        ("insufficient_funds", dict(amount=8), False),
        ("recipient_overflow", dict(b=[8, MAX-7], amount=8), False),
        ("zero_amount", dict(amount=0), False),
        ("self_transfer", dict(recipient=0), False),
        ("sender_out_of_range", dict(sender=2), False),
        ("recipient_out_of_range", dict(recipient=2), False),
        ("unequal_lengths", dict(n=[MAX-1]), False),
        ("bad_tag", dict(bad_tag=True), False),
        ("bad_root", dict(bad_root=True), False),
        ("invalid_work", dict(invalid_work=True), False),
    ]
    cases = []
    for name, override, valid in changes:
        c = base | override
        b, n = c["b"], c["n"]
        sender, recipient, nonce, amount = (c[k] for k in ("sender", "recipient", "nonce", "amount"))
        # Construct the claimed post-state even for invalid transfers. This
        # keeps root mismatch from masking missing validation of the boundary.
        nb, nn = b[:], n[:]
        if sender < len(nb) and recipient < len(nb) and sender < len(nn):
            nb[sender] = (nb[sender] - amount) % (MAX+1)
            nb[recipient] = (nb[recipient] + amount) % (MAX+1)
            nn[sender] = (nonce + 1) % (MAX+1)
        root = state_root(nb, nn)
        if c.get("bad_root"):
            root = bytes([root[0] ^ 1]) + root[1:]
        tag = tag_for(sender, recipient, nonce, amount)
        if c.get("bad_tag"):
            tag = bytes([tag[0] ^ 1]) + tag[1:]
        target = "[0u32; 8]" if c.get("invalid_work") else "[4294967295u32; 8]"
        expected_hash = words(header_hash(c["height"], root, c["timestamp"]))
        checks = lambda var, values: " || ".join(
            f"{var}[{i}] != {v}u64" for i, v in enumerate(values)) or "false"
        expected_b, expected_n = (nb, nn) if valid else (b, n)
        cases.append((name, f"""
{vec("b", [str(v)+"u64" for v in b], "u64")}
{vec("n", [str(v)+"u64" for v in n], "u64")}
let mut key: Vec<u8> = Vec::new();
let mut k: usize = 0;
while k < 32 {{ key.push(k as u8); k = k + 1; }}
let parent: [u32; 8] = {words(PARENT)};
let root: [u32; 8] = {words(root)};
let tag: [u32; 8] = {words(tag)};
let target: [u32; 8] = {target};
let expected_hash: [u32; 8] = {expected_hash};
match native_chain::chain_apply_block(&mut b, &mut n, 99u64,
    {c["previous_height"]}u64, {c["previous_timestamp"]}u64, &parent,
    {c["height"]}u64, {c["timestamp"]}u64, &root, 123u64, &target,
    {sender}, {recipient}, {nonce}u64, {amount}u64, &key, &tag) {{
    Some(h) => {{ {"if !native_ledger::ledger_equal(&h, &expected_hash) { return false; }" if valid else "return false;"} }},
    None => {{ {"return false;" if valid else ""} }},
}}
if b.len() != {len(expected_b)} || n.len() != {len(expected_n)} {{ return false; }}
if {checks("b", expected_b)} || {checks("n", expected_n)} {{ return false; }}
true
"""))
    source = "\n".join(f"fn case_{i}() -> bool {{\n{body}\n}}" for i, (_, body) in enumerate(cases))
    source += "\nfn main() -> i32 {\n"
    source += "\n".join(f"if !case_{i}() {{ return {i+1}; }}" for i in range(len(cases)))
    return source + "\n0\n}\n", [name for name, _ in cases]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    source_text, names = generate()
    with tempfile.TemporaryDirectory() as tmp:
        source, binary = Path(tmp) / "test.ub", Path(tmp) / "test.elf"
        source.write_text(source_text)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        result = subprocess.run([str(binary)], timeout=60)
        if result.returncode:
            name = names[result.returncode-1] if 1 <= result.returncode <= len(names) else "unknown"
            raise SystemExit(f"Transition boundary failed: {name} ({result.returncode})")
    print(f"Passed {len(names)} chain transition boundary cases")


if __name__ == "__main__":
    main()
