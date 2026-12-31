#!/usr/bin/env python3
"""Check F16C and AVX512-BF16 8-lane conversion intrinsics."""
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


class Float16Conversions(unittest.TestCase):
    @unittest.skipUnless(_has_flags("f16c", "avx512_bf16"), "CPU lacks f16c/avx512_bf16")
    def test_f16_and_bf16_roundtrip_bits(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  // Eight f16 values at page+0: 1, 2, -1, 0.5, 3, -2, 0, 4
  __ubeloer_volatile_write16(page + 0, 0x3c00);
  __ubeloer_volatile_write16(page + 2, 0x4000);
  __ubeloer_volatile_write16(page + 4, 0xbc00);
  __ubeloer_volatile_write16(page + 6, 0x3800);
  __ubeloer_volatile_write16(page + 8, 0x4200);
  __ubeloer_volatile_write16(page + 10, 0xc000);
  __ubeloer_volatile_write16(page + 12, 0x0000);
  __ubeloer_volatile_write16(page + 14, 0x4400);
  __ubeloer_vcvtph2ps_8(page, page + 64);
  if __ubeloer_volatile_read32(page + 64) != 0x3f800000 { return 1; }
  if __ubeloer_volatile_read32(page + 68) != 0x40000000 { return 2; }
  if __ubeloer_volatile_read32(page + 72) != 0xbf800000 { return 3; }
  if __ubeloer_volatile_read32(page + 76) != 0x3f000000 { return 4; }
  if __ubeloer_volatile_read32(page + 80) != 0x40400000 { return 5; }
  if __ubeloer_volatile_read32(page + 84) != 0xc0000000 { return 6; }
  if __ubeloer_volatile_read32(page + 88) != 0x00000000 { return 7; }
  if __ubeloer_volatile_read32(page + 92) != 0x40800000 { return 8; }
  __ubeloer_vcvtps2ph_8(page + 64, page + 128);
  if __ubeloer_volatile_read16(page + 128) != 0x3c00 { return 9; }
  if __ubeloer_volatile_read16(page + 130) != 0x4000 { return 10; }
  if __ubeloer_volatile_read16(page + 134) != 0x3800 { return 11; }
  if __ubeloer_volatile_read16(page + 142) != 0x4400 { return 12; }
  // Eight bf16 values at page+256: 1, 2, -1, 0.5, 3, -2, 0, 4
  __ubeloer_volatile_write16(page + 256, 0x3f80);
  __ubeloer_volatile_write16(page + 258, 0x4000);
  __ubeloer_volatile_write16(page + 260, 0xbf80);
  __ubeloer_volatile_write16(page + 262, 0x3f00);
  __ubeloer_volatile_write16(page + 264, 0x4040);
  __ubeloer_volatile_write16(page + 266, 0xc000);
  __ubeloer_volatile_write16(page + 268, 0x0000);
  __ubeloer_volatile_write16(page + 270, 0x4080);
  __ubeloer_vcvtbf16_to_f32_8(page + 256, page + 320);
  if __ubeloer_volatile_read32(page + 320) != 0x3f800000 { return 13; }
  if __ubeloer_volatile_read32(page + 324) != 0x40000000 { return 14; }
  if __ubeloer_volatile_read32(page + 328) != 0xbf800000 { return 15; }
  if __ubeloer_volatile_read32(page + 332) != 0x3f000000 { return 16; }
  if __ubeloer_volatile_read32(page + 336) != 0x40400000 { return 17; }
  if __ubeloer_volatile_read32(page + 340) != 0xc0000000 { return 18; }
  if __ubeloer_volatile_read32(page + 344) != 0x00000000 { return 19; }
  if __ubeloer_volatile_read32(page + 348) != 0x40800000 { return 20; }
  __ubeloer_vcvtf32_to_bf16_8(page + 320, page + 384);
  if __ubeloer_volatile_read16(page + 384) != 0x3f80 { return 21; }
  if __ubeloer_volatile_read16(page + 386) != 0x4000 { return 22; }
  if __ubeloer_volatile_read16(page + 390) != 0x3f00 { return 23; }
  if __ubeloer_volatile_read16(page + 398) != 0x4080 { return 24; }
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


    @unittest.skipUnless(_has_flags("avx2"), "CPU lacks avx2")
    def test_bf16_avx2_software_rne_fallback(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  __ubeloer_volatile_write32(page + 0, 0x3f800000);
  __ubeloer_volatile_write32(page + 4, 0x40000000);
  __ubeloer_volatile_write32(page + 8, 0xbf800000);
  __ubeloer_volatile_write32(page + 12, 0x3f808000);
  __ubeloer_volatile_write32(page + 16, 0x3f818000);
  __ubeloer_volatile_write32(page + 20, 0x3f808001);
  __ubeloer_volatile_write32(page + 24, 0x3f807fff);
  __ubeloer_volatile_write32(page + 28, 0x7f800000);
  __ubeloer_vcvtf32_to_bf16_8_avx2(page, page + 64);
  if __ubeloer_volatile_read16(page + 64) != 0x3f80 { return 1; }
  if __ubeloer_volatile_read16(page + 66) != 0x4000 { return 2; }
  if __ubeloer_volatile_read16(page + 68) != 0xbf80 { return 3; }
  if __ubeloer_volatile_read16(page + 70) != 0x3f80 { return 4; }
  if __ubeloer_volatile_read16(page + 72) != 0x3f82 { return 5; }
  if __ubeloer_volatile_read16(page + 74) != 0x3f81 { return 6; }
  if __ubeloer_volatile_read16(page + 76) != 0x3f80 { return 7; }
  if __ubeloer_volatile_read16(page + 78) != 0x7f80 { return 8; }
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

    @unittest.skipUnless(_has_flags("avx2"), "CPU lacks avx2")
    def test_bf16_avx2_specials_match_hardware_semantics(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  // NaN/Inf batch: quiet low-payload NaNs, preserve upper NaN payload, infinities.
  __ubeloer_volatile_write32(page + 0, 0x7f800001);
  __ubeloer_volatile_write32(page + 4, 0xff800001);
  __ubeloer_volatile_write32(page + 8, 0x7fbfffff);
  __ubeloer_volatile_write32(page + 12, 0x7fa00000);
  __ubeloer_volatile_write32(page + 16, 0x7fffffff);
  __ubeloer_volatile_write32(page + 20, 0xffc00001);
  __ubeloer_volatile_write32(page + 24, 0x7f800000);
  __ubeloer_volatile_write32(page + 28, 0xff800000);
  __ubeloer_vcvtf32_to_bf16_8_avx2(page, page + 256);
  if __ubeloer_volatile_read16(page + 256) != 0x7fc0 { return 1; }
  if __ubeloer_volatile_read16(page + 258) != 0xffc0 { return 2; }
  if __ubeloer_volatile_read16(page + 260) != 0x7fff { return 3; }
  if __ubeloer_volatile_read16(page + 262) != 0x7fe0 { return 4; }
  if __ubeloer_volatile_read16(page + 264) != 0x7fff { return 5; }
  if __ubeloer_volatile_read16(page + 266) != 0xffc0 { return 6; }
  if __ubeloer_volatile_read16(page + 268) != 0x7f80 { return 7; }
  if __ubeloer_volatile_read16(page + 270) != 0xff80 { return 8; }
  // Denormal flush, signed zero, min normal, and overflow to infinity.
  __ubeloer_volatile_write32(page + 32, 0x00000000);
  __ubeloer_volatile_write32(page + 36, 0x80000000);
  __ubeloer_volatile_write32(page + 40, 0x00000001);
  __ubeloer_volatile_write32(page + 44, 0x807fffff);
  __ubeloer_volatile_write32(page + 48, 0x00800000);
  __ubeloer_volatile_write32(page + 52, 0x80800000);
  __ubeloer_volatile_write32(page + 56, 0x7f7fffff);
  __ubeloer_volatile_write32(page + 60, 0xff7fffff);
  __ubeloer_vcvtf32_to_bf16_8_avx2(page + 32, page + 288);
  if __ubeloer_volatile_read16(page + 288) != 0x0000 { return 9; }
  if __ubeloer_volatile_read16(page + 290) != 0x8000 { return 10; }
  if __ubeloer_volatile_read16(page + 292) != 0x0000 { return 11; }
  if __ubeloer_volatile_read16(page + 294) != 0x8000 { return 12; }
  if __ubeloer_volatile_read16(page + 296) != 0x0080 { return 13; }
  if __ubeloer_volatile_read16(page + 298) != 0x8080 { return 14; }
  if __ubeloer_volatile_read16(page + 300) != 0x7f80 { return 15; }
  if __ubeloer_volatile_read16(page + 302) != 0xff80 { return 16; }
  // Finite RNE ties and negatives.
  __ubeloer_volatile_write32(page + 64, 0x3f808000);
  __ubeloer_volatile_write32(page + 68, 0x3f818000);
  __ubeloer_volatile_write32(page + 72, 0x3f808001);
  __ubeloer_volatile_write32(page + 76, 0x3f807fff);
  __ubeloer_volatile_write32(page + 80, 0x3f817fff);
  __ubeloer_volatile_write32(page + 84, 0xbf808000);
  __ubeloer_volatile_write32(page + 88, 0xbf818000);
  __ubeloer_volatile_write32(page + 92, 0xbf808001);
  __ubeloer_vcvtf32_to_bf16_8_avx2(page + 64, page + 320);
  if __ubeloer_volatile_read16(page + 320) != 0x3f80 { return 17; }
  if __ubeloer_volatile_read16(page + 322) != 0x3f82 { return 18; }
  if __ubeloer_volatile_read16(page + 324) != 0x3f81 { return 19; }
  if __ubeloer_volatile_read16(page + 326) != 0x3f80 { return 20; }
  if __ubeloer_volatile_read16(page + 328) != 0x3f81 { return 21; }
  if __ubeloer_volatile_read16(page + 330) != 0xbf80 { return 22; }
  if __ubeloer_volatile_read16(page + 332) != 0xbf82 { return 23; }
  if __ubeloer_volatile_read16(page + 334) != 0xbf81 { return 24; }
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

    @unittest.skipUnless(_has_flags("avx512_bf16"), "CPU lacks avx512_bf16")
    def test_bf16_native_hardware_specials(self):
        # Intel SDM VCVTNEPS2BF16: input denormals are treated as zero, MXCSR is
        # not consulted/updated, NaN keeps upper payload with BF16 quiet bit set.
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  __ubeloer_volatile_write32(page + 0, 0x00008000);
  __ubeloer_volatile_write32(page + 4, 0x00008001);
  __ubeloer_volatile_write32(page + 8, 0x007fffff);
  __ubeloer_volatile_write32(page + 12, 0x80008000);
  __ubeloer_volatile_write32(page + 16, 0x807fffff);
  __ubeloer_volatile_write32(page + 20, 0x00800000);
  __ubeloer_volatile_write32(page + 24, 0x7f800001);
  __ubeloer_volatile_write32(page + 28, 0x7fbfffff);
  __ubeloer_vcvtf32_to_bf16_8(page, page + 64);
  if __ubeloer_volatile_read16(page + 64) != 0x0000 { return 1; }
  if __ubeloer_volatile_read16(page + 66) != 0x0000 { return 2; }
  if __ubeloer_volatile_read16(page + 68) != 0x0000 { return 3; }
  if __ubeloer_volatile_read16(page + 70) != 0x8000 { return 4; }
  if __ubeloer_volatile_read16(page + 72) != 0x8000 { return 5; }
  if __ubeloer_volatile_read16(page + 74) != 0x0080 { return 6; }
  if __ubeloer_volatile_read16(page + 76) != 0x7fc0 { return 7; }
  if __ubeloer_volatile_read16(page + 78) != 0x7fff { return 8; }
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
