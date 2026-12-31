#!/usr/bin/env python3
"""Check branchless constant-time select and equality-mask intrinsics."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))

SOURCE = """
fn main() -> i32 {
  // ct_select64: mask all-ones picks a, zero picks b, arbitrary mask is bitwise.
  let a: u64 = 0x1122334455667788;
  let b: u64 = 0x55778899AABBCCDD;
  if __ubeloer_ct_select64(a, b, 0xFFFFFFFFFFFFFFFF) != a { return 1; }
  if __ubeloer_ct_select64(a, b, 0) != b { return 2; }
  if __ubeloer_ct_select64(a, b, 0x0F0F0F0F0F0F0F0F) != 0x51728394A5B6C7D8 { return 3; }

  if __ubeloer_ct_eq_mask64(0, 0) != 0xFFFFFFFFFFFFFFFF { return 4; }
  if __ubeloer_ct_eq_mask64(0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF) != 0xFFFFFFFFFFFFFFFF { return 5; }
  if __ubeloer_ct_eq_mask64(0x0123456789ABCDEF, 0x0123456789ABCDEF) != 0xFFFFFFFFFFFFFFFF { return 6; }
  if __ubeloer_ct_eq_mask64(0x0123456789ABCDEF, 0x0123456789ABCDEE) != 0 { return 7; }
  if __ubeloer_ct_eq_mask64(0x8000000000000000, 0) != 0 { return 8; }

  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  let mut i: usize = 0;
  while i < 32 {
    __ubeloer_volatile_write8(page + i, (i * 13 + 5) as u8);
    __ubeloer_volatile_write8(page + 64 + i, (i * 13 + 5) as u8);
    i = i + 1;
  }
  if __ubeloer_ct_eq_mask16(page, page + 64) != 0xFFFFFFFFFFFFFFFF { return 9; }
  if __ubeloer_ct_eq_mask32(page, page + 64) != 0xFFFFFFFFFFFFFFFF { return 10; }
  __ubeloer_volatile_write8(page + 15, 0);
  if __ubeloer_ct_eq_mask16(page, page + 64) != 0 { return 11; }
  if __ubeloer_ct_eq_mask32(page, page + 64) != 0 { return 12; }
  __ubeloer_volatile_write8(page + 15, (15 * 13 + 5) as u8);
  __ubeloer_volatile_write8(page + 16, 0);
  if __ubeloer_ct_eq_mask16(page, page + 64) != 0xFFFFFFFFFFFFFFFF { return 13; }
  if __ubeloer_ct_eq_mask32(page, page + 64) != 0 { return 14; }
  __ubeloer_volatile_write8(page + 31, 0);
  if __ubeloer_ct_eq_mask32(page, page + 64) != 0 { return 15; }
  42
}
"""


def _compile(root):
    src = root / "case.ub"
    exe = root / "case"
    src.write_text(SOURCE)
    result = subprocess.run([str(COMPILER), str(src), str(exe)],
                            capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    return exe


class ConstantTimeIntrinsics(unittest.TestCase):
    def test_select_and_eq_masks(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = _compile(Path(tmp))
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)

    @unittest.skipUnless(shutil.which("objdump"), "objdump unavailable")
    def test_helpers_have_no_conditional_branches(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = _compile(Path(tmp))
            disassembly = subprocess.check_output(
                ["objdump", "-d", "-Mintel", str(exe)], text=True)
        for name in ("__ubeloer_ct_select64", "__ubeloer_ct_eq_mask64",
                     "__ubeloer_ct_eq_mask16", "__ubeloer_ct_eq_mask32"):
            m = re.search(r"^[0-9a-f]+ <%s>:$" % re.escape(name), disassembly, re.M)
            self.assertIsNotNone(m, name)
            block_lines = []
            for line in disassembly[m.end():].splitlines():
                if re.match(r"^[0-9a-f]+ <.*>:$", line.strip()):
                    break
                block_lines.append(line)
            block = "\n".join(block_lines)
            self.assertNotRegex(block, r"\t(?:j[a-z]+|loop)\b", name)


if __name__ == "__main__":
    unittest.main()
