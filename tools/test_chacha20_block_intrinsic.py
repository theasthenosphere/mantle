#!/usr/bin/env python3
"""Check native Mantle std::chacha20::block against RFC 8439 section 2.3.2."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class ChaCha20BlockIntrinsic(unittest.TestCase):
    def test_rfc8439_block_vector(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  // RFC 8439 section 2.3.2: key=00..1f, nonce=000000090000004a00000000, counter=1.
  let mut i: usize = 0;
  while i < 32 {
    __ubeloer_volatile_write8(page + i, i as u8);
    i = i + 1;
  }
  __ubeloer_volatile_write32(page + 32, 0x09000000);
  __ubeloer_volatile_write32(page + 36, 0x4A000000);
  __ubeloer_volatile_write32(page + 40, 0);
  std::chacha20::block(page, page + 32, 1, page + 64);
  if __ubeloer_volatile_read64(page + 64) != 0x15593BD1E4E7F110 { return 1; }
  if __ubeloer_volatile_read64(page + 72) != 0xC47120A31FDD0F50 { return 2; }
  if __ubeloer_volatile_read64(page + 80) != 0x0368C033C7F4D1C7 { return 3; }
  if __ubeloer_volatile_read64(page + 88) != 0x4E6CD4C39AAA2204 { return 4; }
  if __ubeloer_volatile_read64(page + 96) != 0x09AA9F07466482D2 { return 5; }
  if __ubeloer_volatile_read64(page + 104) != 0xA2028BD905D7C214 { return 6; }
  if __ubeloer_volatile_read64(page + 112) != 0xB94E16DED19C12B5 { return 7; }
  if __ubeloer_volatile_read64(page + 120) != 0x4E3C50A2E883D0CB { return 8; }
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
