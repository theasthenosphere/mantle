#!/usr/bin/env python3
"""Check PCLMULQDQ carryless 64x64->128 multiply variants."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


def _has_flags(*flags):
    try:
        text = Path("/proc/cpuinfo").read_text()
    except OSError:
        return False
    return all(flag in text for flag in flags)


class PclmulqdqIntrinsics(unittest.TestCase):
    @unittest.skipUnless(_has_flags("pclmulqdq"), "CPU lacks pclmulqdq")
    def test_all_four_half_selectors(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  // A = lo:0x0123456789ABCDEF, hi:0xF0E1D2C3B4A59687
  __ubeloer_volatile_write64(page + 0, 0x0123456789ABCDEF);
  __ubeloer_volatile_write64(page + 8, 0xF0E1D2C3B4A59687);
  // B = lo:0x1122334455667788, hi:0x99AABBCCDDEEFF00
  __ubeloer_volatile_write64(page + 16, 0x1122334455667788);
  __ubeloer_volatile_write64(page + 24, 0x99AABBCCDDEEFF00);

  __ubeloer_pclmulqdq00(page, page + 16, page + 64);
  if __ubeloer_volatile_read64(page + 64) != 0xB88B89D0F483C5F8 { return 1; }
  if __ubeloer_volatile_read64(page + 72) != 0x001331084C1B7D20 { return 2; }

  __ubeloer_pclmulqdq01(page, page + 16, page + 80);
  if __ubeloer_volatile_read64(page + 80) != 0xE816F6EC2C2D32B8 { return 3; }
  if __ubeloer_volatile_read64(page + 88) != 0x0FE1113BCBDAD56F { return 4; }

  __ubeloer_pclmulqdq10(page, page + 16, page + 96);
  if __ubeloer_volatile_read64(page + 96) != 0xB813A968B45BA500 { return 5; }
  if __ubeloer_volatile_read64(page + 104) != 0x008B11B00CC31DD8 { return 6; }

  __ubeloer_pclmulqdq11(page, page + 16, page + 112);
  if __ubeloer_volatile_read64(page + 112) != 0x979E997473857D00 { return 7; }
  if __ubeloer_volatile_read64(page + 120) != 0x70697EA394729AD7 { return 8; }

  // In-place output aliasing the first operand.
  __ubeloer_volatile_write64(page + 128, 0x0123456789ABCDEF);
  __ubeloer_volatile_write64(page + 136, 0xF0E1D2C3B4A59687);
  __ubeloer_pclmulqdq11(page + 128, page + 16, page + 128);
  if __ubeloer_volatile_read64(page + 128) != 0x979E997473857D00 { return 9; }
  if __ubeloer_volatile_read64(page + 136) != 0x70697EA394729AD7 { return 10; }
  42
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "case.ub"
            exe = root / "case"
            src.write_text(source)
            result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
