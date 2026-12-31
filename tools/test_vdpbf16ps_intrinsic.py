#!/usr/bin/env python3
"""Check AVX512-BF16 256-bit dot-product-accumulate intrinsic."""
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


class Vdpbf16psIntrinsic(unittest.TestCase):
    @unittest.skipUnless(_has_flags("avx512_bf16", "avx512vl"),
                         "CPU lacks avx512_bf16/avx512vl")
    def test_vdpbf16ps_8_lanes(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  // A bf16 pairs at page+0: 1,2, -1,0.5, 3,-2, 0,4, 1,1, 2,3, -1,2, 0.5,3
  __ubeloer_volatile_write16(page + 0, 0x3F80);
  __ubeloer_volatile_write16(page + 2, 0x4000);
  __ubeloer_volatile_write16(page + 4, 0xBF80);
  __ubeloer_volatile_write16(page + 6, 0x3F00);
  __ubeloer_volatile_write16(page + 8, 0x4040);
  __ubeloer_volatile_write16(page + 10, 0xC000);
  __ubeloer_volatile_write16(page + 12, 0x0000);
  __ubeloer_volatile_write16(page + 14, 0x4080);
  __ubeloer_volatile_write16(page + 16, 0x3F80);
  __ubeloer_volatile_write16(page + 18, 0x3F80);
  __ubeloer_volatile_write16(page + 20, 0x4000);
  __ubeloer_volatile_write16(page + 22, 0x4040);
  __ubeloer_volatile_write16(page + 24, 0xBF80);
  __ubeloer_volatile_write16(page + 26, 0x4000);
  __ubeloer_volatile_write16(page + 28, 0x3F00);
  __ubeloer_volatile_write16(page + 30, 0x4040);
  // B bf16 pairs at page+32: 2,1, 0.5,3, -2,1, 4,0, 1,-1, 4,1, 3,0.5, -3,1
  __ubeloer_volatile_write16(page + 32, 0x4000);
  __ubeloer_volatile_write16(page + 34, 0x3F80);
  __ubeloer_volatile_write16(page + 36, 0x3F00);
  __ubeloer_volatile_write16(page + 38, 0x4040);
  __ubeloer_volatile_write16(page + 40, 0xC000);
  __ubeloer_volatile_write16(page + 42, 0x3F80);
  __ubeloer_volatile_write16(page + 44, 0x4080);
  __ubeloer_volatile_write16(page + 46, 0x0000);
  __ubeloer_volatile_write16(page + 48, 0x3F80);
  __ubeloer_volatile_write16(page + 50, 0xBF80);
  __ubeloer_volatile_write16(page + 52, 0x4080);
  __ubeloer_volatile_write16(page + 54, 0x3F80);
  __ubeloer_volatile_write16(page + 56, 0x4040);
  __ubeloer_volatile_write16(page + 58, 0x3F00);
  __ubeloer_volatile_write16(page + 60, 0xC040);
  __ubeloer_volatile_write16(page + 62, 0x3F80);
  // Accumulator f32 lanes at page+64: 1, 2, -3, 0.5, 10, -5, 0.25, 7.5.
  __ubeloer_volatile_write32(page + 64, 0x3F800000);
  __ubeloer_volatile_write32(page + 68, 0x40000000);
  __ubeloer_volatile_write32(page + 72, 0xC0400000);
  __ubeloer_volatile_write32(page + 76, 0x3F000000);
  __ubeloer_volatile_write32(page + 80, 0x41200000);
  __ubeloer_volatile_write32(page + 84, 0xC0A00000);
  __ubeloer_volatile_write32(page + 88, 0x3E800000);
  __ubeloer_volatile_write32(page + 92, 0x40F00000);

  __ubeloer_vdpbf16ps_8(page, page + 32, page + 64, page + 96);
  if __ubeloer_volatile_read32(page + 96) != 0x40A00000 { return 1; }
  if __ubeloer_volatile_read32(page + 100) != 0x40400000 { return 2; }
  if __ubeloer_volatile_read32(page + 104) != 0xC1300000 { return 3; }
  if __ubeloer_volatile_read32(page + 108) != 0x3F000000 { return 4; }
  if __ubeloer_volatile_read32(page + 112) != 0x41200000 { return 5; }
  if __ubeloer_volatile_read32(page + 116) != 0x40C00000 { return 6; }
  if __ubeloer_volatile_read32(page + 120) != 0xBFE00000 { return 7; }
  if __ubeloer_volatile_read32(page + 124) != 0x41100000 { return 8; }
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
