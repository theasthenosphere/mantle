#!/usr/bin/env python3
"""Check SHA-NI SHA-256 round and message-schedule intrinsics."""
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


class Sha256NiIntrinsics(unittest.TestCase):
    @unittest.skipUnless(_has_flags("sha_ni"), "CPU lacks sha_ni (SHA-NI)")
    def test_rnds2_msg1_msg2_vectors_and_in_place(self):
        source = """
fn put4(base: usize, a: u32, b: u32, c: u32, d: u32) {
  __ubeloer_volatile_write32(base + 0, a);
  __ubeloer_volatile_write32(base + 4, b);
  __ubeloer_volatile_write32(base + 8, c);
  __ubeloer_volatile_write32(base + 12, d);
}

fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  put4(page + 0, 0x11111111, 0x22222222, 0x33333333, 0x44444444);
  put4(page + 16, 0x0A0B0C0D, 0x1A1B1C1D, 0x2A2B2C2D, 0x3A3B3C3D);
  put4(page + 32, 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5);

  __ubeloer_sha256rnds2(page, page + 16, page + 32, page + 64);
  if __ubeloer_volatile_read32(page + 64) != 0xAB3EC3A9 { return 1; }
  if __ubeloer_volatile_read32(page + 68) != 0x2EB0FF07 { return 2; }
  if __ubeloer_volatile_read32(page + 72) != 0xE5CEA6E1 { return 3; }
  if __ubeloer_volatile_read32(page + 76) != 0x897EE74A { return 4; }

  __ubeloer_sha256msg1(page, page + 16, page + 80);
  if __ubeloer_volatile_read32(page + 80) != 0xD9999999 { return 5; }
  if __ubeloer_volatile_read32(page + 84) != 0xCEEEEEEE { return 6; }
  if __ubeloer_volatile_read32(page + 88) != 0xC4444444 { return 7; }
  if __ubeloer_volatile_read32(page + 92) != 0x1C9A795F { return 8; }

  __ubeloer_sha256msg2(page, page + 16, page + 96);
  if __ubeloer_volatile_read32(page + 96) != 0x04AACBAC { return 9; }
  if __ubeloer_volatile_read32(page + 100) != 0x1BB9D6B7 { return 10; }
  if __ubeloer_volatile_read32(page + 104) != 0x6FD5DBA5 { return 11; }
  if __ubeloer_volatile_read32(page + 108) != 0x15CFC522 { return 12; }

  // In-place output aliasing the first input operand.
  put4(page + 128, 0x11111111, 0x22222222, 0x33333333, 0x44444444);
  __ubeloer_sha256msg1(page + 128, page + 16, page + 128);
  if __ubeloer_volatile_read32(page + 128) != 0xD9999999 { return 13; }
  if __ubeloer_volatile_read32(page + 140) != 0x1C9A795F { return 14; }

  put4(page + 144, 0x11111111, 0x22222222, 0x33333333, 0x44444444);
  __ubeloer_sha256rnds2(page + 144, page + 16, page + 32, page + 144);
  if __ubeloer_volatile_read32(page + 144) != 0xAB3EC3A9 { return 15; }
  if __ubeloer_volatile_read32(page + 156) != 0x897EE74A { return 16; }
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
