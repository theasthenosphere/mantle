#!/usr/bin/env python3
"""Check 64/32-bit atomic exchange, fetch-and, and fetch-or intrinsics."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class AtomicXchgBitops(unittest.TestCase):
    def test_xchg_and_or_semantics_and_widths(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  // 64-bit exchange returns previous value and stores the new one.
  __ubeloer_volatile_write64(page + 0, 0x1122334455667788);
  let old1: u64 = __ubeloer_atomic_xchg(page, 0x0102030405060708);
  if old1 != 0x1122334455667788 { return 1; }
  if __ubeloer_volatile_read64(page) != 0x0102030405060708 { return 2; }
  let old2: u64 = __ubeloer_atomic_xchg(page, 0);
  if old2 != 0x0102030405060708 { return 3; }

  // 32-bit exchange zero-extends the old word and preserves upper 32 bits.
  __ubeloer_volatile_write64(page + 8, 0x1122334455667788);
  let old3: u64 = __ubeloer_atomic_xchg32(page + 8, 0xCAFEBABE);
  if old3 != 0x55667788 { return 4; }
  if __ubeloer_volatile_read64(page + 8) != 0x11223344CAFEBABE { return 5; }
  let old4: u64 = __ubeloer_atomic_xchg32(page + 8, 0xFFFFFFFF);
  if old4 != 0xCAFEBABE { return 6; }
  if __ubeloer_volatile_read64(page + 8) != 0x11223344FFFFFFFF { return 7; }

  // 64-bit fetch-and / fetch-or over all 64 bits including bit 63.
  let all: u64 = 18446744073709551615;
  let high: u64 = 9223372036854775808;
  __ubeloer_volatile_write64(page + 16, all);
  let old5: u64 = __ubeloer_atomic_and(page + 16, 0x0F0F0F0F0F0F0F0F);
  if old5 != all { return 8; }
  if __ubeloer_volatile_read64(page + 16) != 0x0F0F0F0F0F0F0F0F { return 9; }
  let old6: u64 = __ubeloer_atomic_or(page + 16, high);
  if old6 != 0x0F0F0F0F0F0F0F0F { return 10; }
  if __ubeloer_volatile_read64(page + 16) != 0x8F0F0F0F0F0F0F0F { return 11; }

  // 32-bit fetch-and / fetch-or preserve upper 32 bits of the word.
  __ubeloer_volatile_write64(page + 24, 0x11223344F0F0F0F0);
  let old7: u64 = __ubeloer_atomic_and32(page + 24, 0x0FF00FF0);
  if old7 != 0xF0F0F0F0 { return 12; }
  if __ubeloer_volatile_read64(page + 24) != 0x1122334400F000F0 { return 13; }
  let old8: u64 = __ubeloer_atomic_or32(page + 24, 0x80000001);
  if old8 != 0x00F000F0 { return 14; }
  if __ubeloer_volatile_read64(page + 24) != 0x1122334480F000F1 { return 15; }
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
