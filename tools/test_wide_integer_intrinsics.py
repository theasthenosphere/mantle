#!/usr/bin/env python3
"""Check 64x64->128 multiply and 128-bit add/sub carry-chain intrinsics."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class WideIntegerIntrinsics(unittest.TestCase):
    def test_umul128_umulh_add128_sub128(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  // 64x64 -> 128 unsigned multiply and high-half-only form.
  let a1: u64 = 18446744073709551615;
  let b1: u64 = 18446744073709551615;
  __ubeloer_umul128(a1, b1, page);
  if __ubeloer_volatile_read64(page) != 0x0000000000000001 { return 1; }
  if __ubeloer_volatile_read64(page + 8) != 0xFFFFFFFFFFFFFFFE { return 2; }
  if __ubeloer_umulh(a1, b1) != 0xFFFFFFFFFFFFFFFE { return 3; }

  let a2: u64 = 0x0123456789ABCDEF;
  let b2: u64 = 18364758544493064720;
  __ubeloer_umul128(a2, b2, page + 16);
  if __ubeloer_volatile_read64(page + 16) != 0x2236D88FE5618CF0 { return 4; }
  if __ubeloer_volatile_read64(page + 24) != 0x0121FA00AD77D742 { return 5; }
  if __ubeloer_umulh(a2, b2) != 0x0121FA00AD77D742 { return 6; }

  let a3: u64 = 9223372036854775808;
  __ubeloer_umul128(a3, a3, page + 32);
  if __ubeloer_volatile_read64(page + 32) != 0 { return 7; }
  if __ubeloer_volatile_read64(page + 40) != 0x4000000000000000 { return 8; }
  if __ubeloer_umulh(a3, a3) != 0x4000000000000000 { return 9; }

  // 128-bit add without carry.
  __ubeloer_volatile_write64(page + 64, 0x1111111111111111);
  __ubeloer_volatile_write64(page + 72, 0x2222222222222222);
  __ubeloer_volatile_write64(page + 80, 0x3333333333333333);
  __ubeloer_volatile_write64(page + 88, 0x4444444444444444);
  if __ubeloer_add128(page + 64, page + 80, page + 96) != 0 { return 10; }
  if __ubeloer_volatile_read64(page + 96) != 0x4444444444444444 { return 11; }
  if __ubeloer_volatile_read64(page + 104) != 0x6666666666666666 { return 12; }

  // 128-bit add overflowing 128 bits: (2^128 - 1) + 1.
  __ubeloer_volatile_write64(page + 112, 0xFFFFFFFFFFFFFFFF);
  __ubeloer_volatile_write64(page + 120, 0xFFFFFFFFFFFFFFFF);
  __ubeloer_volatile_write64(page + 128, 0x0000000000000001);
  __ubeloer_volatile_write64(page + 136, 0x0000000000000000);
  if __ubeloer_add128(page + 112, page + 128, page + 144) != 1 { return 13; }
  if __ubeloer_volatile_read64(page + 144) != 0 { return 14; }
  if __ubeloer_volatile_read64(page + 152) != 0 { return 15; }

  // 128-bit add carrying from low limb into high limb.
  __ubeloer_volatile_write64(page + 160, 0xFFFFFFFFFFFFFFFF);
  __ubeloer_volatile_write64(page + 168, 0x0000000000000000);
  __ubeloer_volatile_write64(page + 176, 0x0000000000000001);
  __ubeloer_volatile_write64(page + 184, 0x0000000000000000);
  if __ubeloer_add128(page + 160, page + 176, page + 192) != 0 { return 16; }
  if __ubeloer_volatile_read64(page + 192) != 0 { return 17; }
  if __ubeloer_volatile_read64(page + 200) != 0x0000000000000001 { return 18; }

  // 128-bit sub without borrow: (2^128 - 1) - 1.
  __ubeloer_volatile_write64(page + 208, 0xFFFFFFFFFFFFFFFF);
  __ubeloer_volatile_write64(page + 216, 0xFFFFFFFFFFFFFFFF);
  __ubeloer_volatile_write64(page + 224, 0x0000000000000001);
  __ubeloer_volatile_write64(page + 232, 0x0000000000000000);
  if __ubeloer_sub128(page + 208, page + 224, page + 240) != 0 { return 19; }
  if __ubeloer_volatile_read64(page + 240) != 0xFFFFFFFFFFFFFFFE { return 20; }
  if __ubeloer_volatile_read64(page + 248) != 0xFFFFFFFFFFFFFFFF { return 21; }

  // 128-bit sub with borrow: 0 - 1 = all ones, borrow 1.
  __ubeloer_volatile_write64(page + 256, 0);
  __ubeloer_volatile_write64(page + 264, 0);
  __ubeloer_volatile_write64(page + 272, 0x0000000000000001);
  __ubeloer_volatile_write64(page + 280, 0);
  if __ubeloer_sub128(page + 256, page + 272, page + 288) != 1 { return 22; }
  if __ubeloer_volatile_read64(page + 288) != 0xFFFFFFFFFFFFFFFF { return 23; }
  if __ubeloer_volatile_read64(page + 296) != 0xFFFFFFFFFFFFFFFF { return 24; }

  // 128-bit sub borrowing from high limb only: 2^64 - 1.
  __ubeloer_volatile_write64(page + 304, 0);
  __ubeloer_volatile_write64(page + 312, 0x0000000000000001);
  __ubeloer_volatile_write64(page + 320, 0x0000000000000001);
  __ubeloer_volatile_write64(page + 328, 0);
  if __ubeloer_sub128(page + 304, page + 320, page + 336) != 0 { return 25; }
  if __ubeloer_volatile_read64(page + 336) != 0xFFFFFFFFFFFFFFFF { return 26; }
  if __ubeloer_volatile_read64(page + 344) != 0 { return 27; }

  // In-place output aliasing its first input for add128.
  __ubeloer_volatile_write64(page + 352, 0x1111111111111111);
  __ubeloer_volatile_write64(page + 360, 0x2222222222222222);
  __ubeloer_volatile_write64(page + 368, 0x3333333333333333);
  __ubeloer_volatile_write64(page + 376, 0x4444444444444444);
  if __ubeloer_add128(page + 352, page + 368, page + 352) != 0 { return 28; }
  if __ubeloer_volatile_read64(page + 352) != 0x4444444444444444 { return 29; }
  if __ubeloer_volatile_read64(page + 360) != 0x6666666666666666 { return 30; }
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
