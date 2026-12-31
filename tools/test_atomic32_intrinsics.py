#!/usr/bin/env python3
"""Check 32-bit atomic load/store/cas/fadd intrinsics and fence calls."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class Atomic32Intrinsics(unittest.TestCase):
    def test_atomic32_semantics_and_width(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  __ubeloer_volatile_write64(page, 0x1122334412345678);
  __ubeloer_atomic_store32(page, 42);
  let full: u64 = __ubeloer_volatile_read64(page);
  if full != 0x112233440000002A { return 1; }
  if __ubeloer_atomic_load32(page) != 42 { return 2; }
  let old_add: u64 = __ubeloer_atomic_fadd32(page, 1);
  if old_add != 42 { return 3; }
  if __ubeloer_atomic_load32(page) != 43 { return 4; }
  let old_cas: u64 = __ubeloer_atomic_cas32(page, 43, 99);
  if old_cas != 43 { return 5; }
  if __ubeloer_atomic_load32(page) != 99 { return 6; }
  let old_fail: u64 = __ubeloer_atomic_cas32(page, 42, 7);
  if old_fail != 99 { return 7; }
  if __ubeloer_atomic_load32(page) != 99 { return 8; }
  __ubeloer_atomic_store32(page, 0xFFFFFFFF);
  let wrap: u64 = __ubeloer_atomic_fadd32(page, 1);
  if wrap != 4294967295 { return 9; }
  if __ubeloer_atomic_load32(page) != 0 { return 10; }
  __ubeloer_lfence();
  __ubeloer_sfence();
  __ubeloer_mfence();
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
