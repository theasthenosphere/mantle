#!/usr/bin/env python3
"""Check GFNI byte-wise GF(2^8) multiply intrinsic (AES polynomial 0x11B)."""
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


class GfniIntrinsics(unittest.TestCase):
    @unittest.skipUnless(_has_flags("gfni"), "CPU lacks gfni")
    def test_gf2p8mulb_16_bytes(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  // A = [i*17 mod 256], B = [0x11,0x22,...,0xFF,0x00]
  __ubeloer_volatile_write8(page + 0, 0x00);
  __ubeloer_volatile_write8(page + 1, 0x11);
  __ubeloer_volatile_write8(page + 2, 0x22);
  __ubeloer_volatile_write8(page + 3, 0x33);
  __ubeloer_volatile_write8(page + 4, 0x44);
  __ubeloer_volatile_write8(page + 5, 0x55);
  __ubeloer_volatile_write8(page + 6, 0x66);
  __ubeloer_volatile_write8(page + 7, 0x77);
  __ubeloer_volatile_write8(page + 8, 0x88);
  __ubeloer_volatile_write8(page + 9, 0x99);
  __ubeloer_volatile_write8(page + 10, 0xAA);
  __ubeloer_volatile_write8(page + 11, 0xBB);
  __ubeloer_volatile_write8(page + 12, 0xCC);
  __ubeloer_volatile_write8(page + 13, 0xDD);
  __ubeloer_volatile_write8(page + 14, 0xEE);
  __ubeloer_volatile_write8(page + 15, 0xFF);
  __ubeloer_volatile_write8(page + 16, 0x11);
  __ubeloer_volatile_write8(page + 17, 0x22);
  __ubeloer_volatile_write8(page + 18, 0x33);
  __ubeloer_volatile_write8(page + 19, 0x44);
  __ubeloer_volatile_write8(page + 20, 0x55);
  __ubeloer_volatile_write8(page + 21, 0x66);
  __ubeloer_volatile_write8(page + 22, 0x77);
  __ubeloer_volatile_write8(page + 23, 0x88);
  __ubeloer_volatile_write8(page + 24, 0x99);
  __ubeloer_volatile_write8(page + 25, 0xAA);
  __ubeloer_volatile_write8(page + 26, 0xBB);
  __ubeloer_volatile_write8(page + 27, 0xCC);
  __ubeloer_volatile_write8(page + 28, 0xDD);
  __ubeloer_volatile_write8(page + 29, 0xEE);
  __ubeloer_volatile_write8(page + 30, 0xFF);
  __ubeloer_volatile_write8(page + 31, 0x00);

  __ubeloer_gf2p8mulb(page, page + 16, page + 64);
  if __ubeloer_volatile_read8(page + 64) != 0x00 { return 1; }
  if __ubeloer_volatile_read8(page + 65) != 0x34 { return 2; }
  if __ubeloer_volatile_read8(page + 66) != 0x5C { return 3; }
  if __ubeloer_volatile_read8(page + 67) != 0xB8 { return 4; }
  if __ubeloer_volatile_read8(page + 68) != 0xD3 { return 5; }
  if __ubeloer_volatile_read8(page + 69) != 0x37 { return 6; }
  if __ubeloer_volatile_read8(page + 70) != 0x8F { return 7; }
  if __ubeloer_volatile_read8(page + 71) != 0x06 { return 8; }
  if __ubeloer_volatile_read8(page + 72) != 0x0A { return 9; }
  if __ubeloer_volatile_read8(page + 73) != 0x85 { return 10; }
  if __ubeloer_volatile_read8(page + 74) != 0x56 { return 11; }
  if __ubeloer_volatile_read8(page + 75) != 0x64 { return 12; }
  if __ubeloer_volatile_read8(page + 76) != 0xD9 { return 13; }
  if __ubeloer_volatile_read8(page + 77) != 0x86 { return 14; }
  if __ubeloer_volatile_read8(page + 78) != 0x85 { return 15; }
  if __ubeloer_volatile_read8(page + 79) != 0x00 { return 16; }

  // In-place output aliasing the first operand.
  __ubeloer_volatile_write8(page + 96, 0x00);
  __ubeloer_volatile_write8(page + 97, 0x11);
  __ubeloer_volatile_write8(page + 98, 0x22);
  __ubeloer_volatile_write8(page + 99, 0x33);
  __ubeloer_volatile_write8(page + 100, 0x44);
  __ubeloer_volatile_write8(page + 101, 0x55);
  __ubeloer_volatile_write8(page + 102, 0x66);
  __ubeloer_volatile_write8(page + 103, 0x77);
  __ubeloer_volatile_write8(page + 104, 0x88);
  __ubeloer_volatile_write8(page + 105, 0x99);
  __ubeloer_volatile_write8(page + 106, 0xAA);
  __ubeloer_volatile_write8(page + 107, 0xBB);
  __ubeloer_volatile_write8(page + 108, 0xCC);
  __ubeloer_volatile_write8(page + 109, 0xDD);
  __ubeloer_volatile_write8(page + 110, 0xEE);
  __ubeloer_volatile_write8(page + 111, 0xFF);
  __ubeloer_gf2p8mulb(page + 96, page + 16, page + 96);
  if __ubeloer_volatile_read8(page + 96) != 0x00 { return 17; }
  if __ubeloer_volatile_read8(page + 99) != 0xB8 { return 18; }
  if __ubeloer_volatile_read8(page + 111) != 0x00 { return 19; }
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
