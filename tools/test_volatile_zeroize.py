#!/usr/bin/env python3
"""Check opaque volatile_zeroize memory wiping semantics."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class VolatileZeroize(unittest.TestCase):
    def test_zeroize_only_requested_range(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  let mut i: usize = 0;
  while i < 512 {
    __ubeloer_volatile_write8(page + i, (i + 7) as u8);
    i = i + 1;
  }
  __ubeloer_volatile_zeroize(page, 256);
  i = 0;
  while i < 256 {
    if (__ubeloer_volatile_read8(page + i) as u8) != 0 { return 1; }
    i = i + 1;
  }
  if (__ubeloer_volatile_read8(page + 256) as u8) != 7 { return 2; }
  if (__ubeloer_volatile_read8(page + 511) as u8) != 6 { return 3; }
  __ubeloer_volatile_zeroize(page, 0);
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
