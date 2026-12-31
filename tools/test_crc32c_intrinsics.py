#!/usr/bin/env python3
"""Check SSE4.2 CRC32C accumulator intrinsics against standard check value."""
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


class Crc32cIntrinsics(unittest.TestCase):
    @unittest.skipUnless(_has_flags("sse4_2"), "CPU lacks sse4_2")
    def test_u8_u16_u32_u64_match_crc32c_check(self):
        source = """
fn main() -> i32 {
  // CRC-32C standard check: "123456789" -> 0xE3069283 after init/final ~.
  let c64: u64 = __ubeloer_crc32c_u64(0xFFFFFFFF, 0x3837363534333231);
  if c64 != 0x9F787F65 { return 1; }
  let c8a: u64 = __ubeloer_crc32c_u8(c64, 0x39);
  if c8a != 0x1CF96D7C { return 2; }
  if (c8a ^ 0xFFFFFFFF) != 0xE3069283 { return 3; }

  let x1: u64 = __ubeloer_crc32c_u32(0xFFFFFFFF, 0x34333231);
  if x1 != 0x09C50B11 { return 4; }
  let x2: u64 = __ubeloer_crc32c_u32(x1, 0x38373635);
  if x2 != 0x9F787F65 { return 5; }
  let x3: u64 = __ubeloer_crc32c_u8(x2, 0x39);
  if x3 != 0x1CF96D7C { return 6; }
  if (x3 ^ 0xFFFFFFFF) != 0xE3069283 { return 7; }

  let y1: u64 = __ubeloer_crc32c_u16(0xFFFFFFFF, 0x3231);
  if y1 != 0x8CAA3B9F { return 8; }
  let y2: u64 = __ubeloer_crc32c_u16(y1, 0x3433);
  if y2 != 0x09C50B11 { return 9; }
  let y3: u64 = __ubeloer_crc32c_u16(y2, 0x3635);
  if y3 != 0xBECA8E79 { return 10; }
  let y4: u64 = __ubeloer_crc32c_u16(y3, 0x3837);
  if y4 != 0x9F787F65 { return 11; }
  let y5: u64 = __ubeloer_crc32c_u8(y4, 0x39);
  if y5 != 0x1CF96D7C { return 12; }
  if (y5 ^ 0xFFFFFFFF) != 0xE3069283 { return 13; }

  // Byte-at-a-time chain over "123456789".
  let mut z: u64 = 0xFFFFFFFF;
  let mut ch: u64 = 0x31;
  while ch <= 0x39 {
    z = __ubeloer_crc32c_u8(z, ch);
    ch = ch + 1;
  }
  if (z ^ 0xFFFFFFFF) != 0xE3069283 { return 14; }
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
