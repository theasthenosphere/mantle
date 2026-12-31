#!/usr/bin/env python3
"""Check AVX512-VNNI 256-bit dot-product-accumulate intrinsics."""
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


class VnniIntrinsics(unittest.TestCase):
    @unittest.skipUnless(_has_flags("avx512_vnni", "avx512vl"),
                         "CPU lacks avx512_vnni/avx512vl")
    def test_vpdpbusd_and_vpdpwssd_8_lanes(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  // a = [(i*7+3) mod 256 for i in 0..31]
  __ubeloer_volatile_write8(page + 0, 0x03);
  __ubeloer_volatile_write8(page + 1, 0x0A);
  __ubeloer_volatile_write8(page + 2, 0x11);
  __ubeloer_volatile_write8(page + 3, 0x18);
  __ubeloer_volatile_write8(page + 4, 0x1F);
  __ubeloer_volatile_write8(page + 5, 0x26);
  __ubeloer_volatile_write8(page + 6, 0x2D);
  __ubeloer_volatile_write8(page + 7, 0x34);
  __ubeloer_volatile_write8(page + 8, 0x3B);
  __ubeloer_volatile_write8(page + 9, 0x42);
  __ubeloer_volatile_write8(page + 10, 0x49);
  __ubeloer_volatile_write8(page + 11, 0x50);
  __ubeloer_volatile_write8(page + 12, 0x57);
  __ubeloer_volatile_write8(page + 13, 0x5E);
  __ubeloer_volatile_write8(page + 14, 0x65);
  __ubeloer_volatile_write8(page + 15, 0x6C);
  __ubeloer_volatile_write8(page + 16, 0x73);
  __ubeloer_volatile_write8(page + 17, 0x7A);
  __ubeloer_volatile_write8(page + 18, 0x81);
  __ubeloer_volatile_write8(page + 19, 0x88);
  __ubeloer_volatile_write8(page + 20, 0x8F);
  __ubeloer_volatile_write8(page + 21, 0x96);
  __ubeloer_volatile_write8(page + 22, 0x9D);
  __ubeloer_volatile_write8(page + 23, 0xA4);
  __ubeloer_volatile_write8(page + 24, 0xAB);
  __ubeloer_volatile_write8(page + 25, 0xB2);
  __ubeloer_volatile_write8(page + 26, 0xB9);
  __ubeloer_volatile_write8(page + 27, 0xC0);
  __ubeloer_volatile_write8(page + 28, 0xC7);
  __ubeloer_volatile_write8(page + 29, 0xCE);
  __ubeloer_volatile_write8(page + 30, 0xD5);
  __ubeloer_volatile_write8(page + 31, 0xDC);
  // b = [alternating -(i+1), +(i+1) as i8]
  __ubeloer_volatile_write8(page + 32, 0xFF);
  __ubeloer_volatile_write8(page + 33, 0x02);
  __ubeloer_volatile_write8(page + 34, 0xFD);
  __ubeloer_volatile_write8(page + 35, 0x04);
  __ubeloer_volatile_write8(page + 36, 0xFB);
  __ubeloer_volatile_write8(page + 37, 0x06);
  __ubeloer_volatile_write8(page + 38, 0xF9);
  __ubeloer_volatile_write8(page + 39, 0x08);
  __ubeloer_volatile_write8(page + 40, 0xF7);
  __ubeloer_volatile_write8(page + 41, 0x0A);
  __ubeloer_volatile_write8(page + 42, 0xF5);
  __ubeloer_volatile_write8(page + 43, 0x0C);
  __ubeloer_volatile_write8(page + 44, 0xF3);
  __ubeloer_volatile_write8(page + 45, 0x0E);
  __ubeloer_volatile_write8(page + 46, 0xF1);
  __ubeloer_volatile_write8(page + 47, 0x10);
  __ubeloer_volatile_write8(page + 48, 0xEF);
  __ubeloer_volatile_write8(page + 49, 0x12);
  __ubeloer_volatile_write8(page + 50, 0xED);
  __ubeloer_volatile_write8(page + 51, 0x14);
  __ubeloer_volatile_write8(page + 52, 0xEB);
  __ubeloer_volatile_write8(page + 53, 0x16);
  __ubeloer_volatile_write8(page + 54, 0xE9);
  __ubeloer_volatile_write8(page + 55, 0x18);
  __ubeloer_volatile_write8(page + 56, 0xE7);
  __ubeloer_volatile_write8(page + 57, 0x1A);
  __ubeloer_volatile_write8(page + 58, 0xE5);
  __ubeloer_volatile_write8(page + 59, 0x1C);
  __ubeloer_volatile_write8(page + 60, 0xE3);
  __ubeloer_volatile_write8(page + 61, 0x1E);
  __ubeloer_volatile_write8(page + 62, 0xE1);
  __ubeloer_volatile_write8(page + 63, 0x20);
  // acc[0..8] = i*1000 - 3500
  __ubeloer_volatile_write32(page + 64, 0xFFFFF254);
  __ubeloer_volatile_write32(page + 68, 0xFFFFF63C);
  __ubeloer_volatile_write32(page + 72, 0xFFFFFA24);
  __ubeloer_volatile_write32(page + 76, 0xFFFFFE0C);
  __ubeloer_volatile_write32(page + 80, 0x000001F4);
  __ubeloer_volatile_write32(page + 84, 0x000005DC);
  __ubeloer_volatile_write32(page + 88, 0x000009C4);
  __ubeloer_volatile_write32(page + 92, 0x00000DAC);

  __ubeloer_vpdpbusd_8(page, page + 32, page + 64, page + 128);
  if __ubeloer_volatile_read32(page + 128) != 0xFFFFF292 { return 1; }
  if __ubeloer_volatile_read32(page + 132) != 0xFFFFF6EA { return 2; }
  if __ubeloer_volatile_read32(page + 136) != 0xFFFFFB42 { return 3; }
  if __ubeloer_volatile_read32(page + 140) != 0xFFFFFF9A { return 4; }
  if __ubeloer_volatile_read32(page + 144) != 0x000003F2 { return 5; }
  if __ubeloer_volatile_read32(page + 148) != 0x0000084A { return 6; }
  if __ubeloer_volatile_read32(page + 152) != 0x00000CA2 { return 7; }
  if __ubeloer_volatile_read32(page + 156) != 0x000010FA { return 8; }

  // a16 = [i*1234-9000 as i16], b16 = [alternating -(i*321+100), +(i*321+100) as i16]
  __ubeloer_volatile_write16(page + 160, 0xDCD8);
  __ubeloer_volatile_write16(page + 162, 0xE1AA);
  __ubeloer_volatile_write16(page + 164, 0xE67C);
  __ubeloer_volatile_write16(page + 166, 0xEB4E);
  __ubeloer_volatile_write16(page + 168, 0xF020);
  __ubeloer_volatile_write16(page + 170, 0xF4F2);
  __ubeloer_volatile_write16(page + 172, 0xF9C4);
  __ubeloer_volatile_write16(page + 174, 0xFE96);
  __ubeloer_volatile_write16(page + 176, 0x0368);
  __ubeloer_volatile_write16(page + 178, 0x083A);
  __ubeloer_volatile_write16(page + 180, 0x0D0C);
  __ubeloer_volatile_write16(page + 182, 0x11DE);
  __ubeloer_volatile_write16(page + 184, 0x16B0);
  __ubeloer_volatile_write16(page + 186, 0x1B82);
  __ubeloer_volatile_write16(page + 188, 0x2054);
  __ubeloer_volatile_write16(page + 190, 0x2526);
  __ubeloer_volatile_write16(page + 192, 0xFF9C);
  __ubeloer_volatile_write16(page + 194, 0x01A5);
  __ubeloer_volatile_write16(page + 196, 0xFD1A);
  __ubeloer_volatile_write16(page + 198, 0x0427);
  __ubeloer_volatile_write16(page + 200, 0xFA98);
  __ubeloer_volatile_write16(page + 202, 0x06A9);
  __ubeloer_volatile_write16(page + 204, 0xF816);
  __ubeloer_volatile_write16(page + 206, 0x092B);
  __ubeloer_volatile_write16(page + 208, 0xF594);
  __ubeloer_volatile_write16(page + 210, 0x0BAD);
  __ubeloer_volatile_write16(page + 212, 0xF312);
  __ubeloer_volatile_write16(page + 214, 0x0E2F);
  __ubeloer_volatile_write16(page + 216, 0xF090);
  __ubeloer_volatile_write16(page + 218, 0x10B1);
  __ubeloer_volatile_write16(page + 220, 0xEE0E);
  __ubeloer_volatile_write16(page + 222, 0x1333);

  __ubeloer_vpdpwssd_8(page + 160, page + 192, page + 64, page + 224);
  if __ubeloer_volatile_read32(page + 224) != 0xFFDBCA86 { return 9; }
  if __ubeloer_volatile_read32(page + 228) != 0xFFF3FBB6 { return 10; }
  if __ubeloer_volatile_read32(page + 232) != 0x000C2CE6 { return 11; }
  if __ubeloer_volatile_read32(page + 236) != 0x00245E16 { return 12; }
  if __ubeloer_volatile_read32(page + 240) != 0x003C8F46 { return 13; }
  if __ubeloer_volatile_read32(page + 244) != 0x0054C076 { return 14; }
  if __ubeloer_volatile_read32(page + 248) != 0x006CF1A6 { return 15; }
  if __ubeloer_volatile_read32(page + 252) != 0x008522D6 { return 16; }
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
