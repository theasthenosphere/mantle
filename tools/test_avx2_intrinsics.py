#!/usr/bin/env python3
"""Check AVX2/FMA inference and q4/q8 dot-product runtime intrinsics."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class Avx2Intrinsics(unittest.TestCase):
    def test_fma_and_integer_dot_intrinsics(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  // Packed f32 buffers (raw bit patterns) for vfmadd231ps.
  __ubeloer_volatile_write32(page + 0, 0x3f800000);
  __ubeloer_volatile_write32(page + 4, 0x40000000);
  __ubeloer_volatile_write32(page + 8, 0x40400000);
  __ubeloer_volatile_write32(page + 12, 0x40800000);
  __ubeloer_volatile_write32(page + 16, 0x40a00000);
  __ubeloer_volatile_write32(page + 20, 0x40c00000);
  __ubeloer_volatile_write32(page + 24, 0x40e00000);
  __ubeloer_volatile_write32(page + 28, 0x41000000);
  let mut i: usize = 0;
  while i < 8 {
    __ubeloer_volatile_write32(page + 32 + i * 4, 0x40000000);
    __ubeloer_volatile_write32(page + 64 + i * 4, 0x3f000000);
    i = i + 1;
  }
  __ubeloer_vfmadd231ps(page, page + 32, page + 64, page + 96);
  if __ubeloer_volatile_read32(page + 96) != 0x40200000 { return 1; }
  if __ubeloer_volatile_read32(page + 112) != 0x41280000 { return 2; }
  if __ubeloer_volatile_read32(page + 124) != 0x41840000 { return 3; }
  let ad: [f64; 4] = [1.5, 2.5, 3.5, 4.5];
  let bd: [f64; 4] = [2.0, 2.0, 2.0, 2.0];
  let cd: [f64; 4] = [0.25, 0.25, 0.25, 0.25];
  let mut od: [f64; 4] = [0.0, 0.0, 0.0, 0.0];
  __ubeloer_vfmadd231pd(&ad as *const f64 as usize, &bd as *const f64 as usize, &cd as *const f64 as usize, &mut od as *mut f64 as usize);
  if od[0] != 3.25 { return 4; }
  if od[3] != 9.25 { return 5; }
  let m = page + 512;
  i = 0;
  while i < 32 {
    __ubeloer_volatile_write8(m + i, (i + 1) as u8);
    __ubeloer_volatile_write8(m + 32 + i, (2 * (i + 1)) as u8);
    i = i + 1;
  }
  __ubeloer_vpmaddubsw(m, m + 32, m + 64);
  if __ubeloer_volatile_read16(m + 64) != 10 { return 6; }
  if __ubeloer_volatile_read16(m + 94) != 3970 { return 7; }
  i = 0;
  while i < 16 {
    __ubeloer_volatile_write16(m + 128 + i * 2, (i + 1) as u16);
    __ubeloer_volatile_write16(m + 160 + i * 2, (2 * (i + 1)) as u16);
    i = i + 1;
  }
  __ubeloer_vpmaddwd(m + 128, m + 160, m + 192);
  if __ubeloer_volatile_read32(m + 192) != 10 { return 8; }
  if __ubeloer_volatile_read32(m + 220) != 962 { return 9; }
  let src = page + 1024;
  let dst = page + 1536;
  i = 0;
  while i < 32 {
    __ubeloer_volatile_write8(src + i, (i + 100) as u8);
    i = i + 1;
  }
  __ubeloer_vmovdqa_load_ymm(src, dst);
  if (__ubeloer_volatile_read8(dst + 17) as u8) != 117 { return 10; }
  let dst2 = page + 2048;
  __ubeloer_vmovdqa_store_ymm(src, dst2);
  if (__ubeloer_volatile_read8(dst2 + 31) as u8) != 131 { return 11; }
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
