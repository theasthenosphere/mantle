#!/usr/bin/env python3
"""Exercise short/long x86 branches with varying forward and backward spans."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class BranchRelaxation(unittest.TestCase):
    def compile_case(self, root, count):
        source = (
            "fn main() -> i32 { let mut i: i64 = 0; let mut acc: i64 = 0; "
            "while i < 5 { if i % 2 == 0 { "
            + "acc = acc + 3; " * count
            + "} else { acc = acc - 2; } i = i + 1; } (acc % 251) as i32 }"
        )
        src, exe = root / f"case-{count}.ub", root / f"case-{count}"
        src.write_text(source)
        subprocess.run([str(COMPILER), str(src), str(exe)], check=True,
                       capture_output=True, timeout=30)
        return exe

    def test_branch_spans_preserve_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            for count in (0, 1, 4, 8, 10, 12, 14, 16, 24, 32, 64):
                with self.subTest(count=count):
                    exe = self.compile_case(Path(tmp), count)
                    value = 9 * count - 4
                    remainder = value % 251 if value >= 0 else -((-value) % 251)
                    result = subprocess.run([str(exe)], capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, remainder & 255)
                    self.assertEqual(result.stdout, b"")
                    self.assertEqual(result.stderr, b"")

    @unittest.skipUnless(shutil.which("objdump"), "objdump unavailable")
    def test_encoded_targets_are_instruction_boundaries(self):
        short_count = long_count = 0
        with tempfile.TemporaryDirectory() as tmp:
            for count in range(41):
                exe = self.compile_case(Path(tmp), count)
                disassembly = subprocess.check_output(
                    ["objdump", "-d", "--insn-width=16", str(exe)], text=True)
                instructions = {}
                for line in disassembly.splitlines():
                    parts = line.split("\t")
                    if len(parts) < 3 or not re.fullmatch(r"\s*[0-9a-f]+:", parts[0]):
                        continue
                    address = int(parts[0].strip().rstrip(":"), 16)
                    instructions[address] = (bytes.fromhex(parts[1]), parts[2].strip())
                for address, (encoded, assembly) in instructions.items():
                    branch = re.match(r"j[a-z]+\s+([0-9a-f]+)\b", assembly)
                    if not branch:
                        continue
                    target = int(branch.group(1), 16)
                    if encoded[0] == 0xEB or 0x70 <= encoded[0] <= 0x7F:
                        displacement = int.from_bytes(encoded[1:2], "little", signed=True)
                        short_count += 1
                    elif encoded[0] == 0xE9 or (encoded[0] == 0x0F and 0x80 <= encoded[1] <= 0x8F):
                        displacement = int.from_bytes(encoded[-4:], "little", signed=True)
                        long_count += 1
                    else:
                        continue
                    with self.subTest(count=count, address=hex(address)):
                        self.assertEqual(address + len(encoded) + displacement, target)
                        self.assertIn(target, instructions)
        self.assertGreater(short_count, 0)
        self.assertGreater(long_count, 0)

    @unittest.skipUnless(shutil.which("objdump"), "objdump unavailable")
    def test_forward_branch_accounts_for_its_own_shrink(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = self.compile_case(Path(tmp), 18)
            disassembly = subprocess.check_output(["objdump", "-d", str(exe)], text=True)
            # A forward jump at this span fits rel8 only after its own
            # five-byte encoding is shortened.
            self.assertRegex(disassembly, r"(?m)^\s*[0-9a-f]+:\s+eb 7[cdef]\s")

    @unittest.skipUnless(shutil.which("objdump"), "objdump unavailable")
    def test_both_branch_encodings_are_emitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = self.compile_case(Path(tmp), 32)
            disassembly = subprocess.check_output(["objdump", "-d", str(exe)], text=True)
            self.assertRegex(disassembly, r"(?m)^\s*[0-9a-f]+:\s+(?:eb|7[0-9a-f])\s")
            self.assertRegex(disassembly, r"(?m)^\s*[0-9a-f]+:\s+(?:e9|0f 8[0-9a-f])\s")


if __name__ == "__main__":
    unittest.main()
