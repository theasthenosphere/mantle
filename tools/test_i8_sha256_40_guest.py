#!/usr/bin/env python3
"""Check the freestanding SHA-256 specialization against hashlib."""
import argparse
import hashlib
from pathlib import Path
import random
import subprocess
import tempfile

from i8_sha256_40_guest_source import native_sha_unit
from test_native_modules import words


def source():
    rng = random.Random(52)
    messages = [bytes(40), bytes([255]) * 40, bytes(range(40)), bytes(reversed(range(40)))]
    messages += [rng.randbytes(40) for _ in range(64)]
    checks = []
    for msg in messages:
        args = ", ".join(f"{int.from_bytes(msg[i:i+8], 'little')}u64" for i in range(0, 40, 8))
        digest = words(hashlib.sha256(msg).digest())
        checks.append(f"{{ let expected: [u32; 8] = {digest}; "
                      f"if !native_ledger::verify_sha256_40({args}, &expected) {{ return false; }} "
                      "let mut i: usize = 0; while i < 8 { "
                      "let mut wrong = expected; wrong[i] = wrong[i] ^ 1u32; "
                      f"if native_ledger::verify_sha256_40({args}, &wrong) {{ return false; }} "
                      "i = i + 1; } }")
    return native_sha_unit() + "fn check() -> bool {\n" + "\n".join(checks) + """
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    a = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-sha40-") as tmp:
        root = Path(tmp)
        unit, binary = root / "unit.ub", root / "probe"
        unit.write_text(source())
        subprocess.run([str(a.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("SHA-256/40: 68 hashlib vectors and digest rejection passed")


if __name__ == "__main__":
    main()
