#!/usr/bin/env python3
"""Check native Mantle std::chacha20::xor against RFC 8439 section 2.4.2."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class ChaCha20XorIntrinsic(unittest.TestCase):
    def test_rfc8439_sunscreen_vector_inplace_and_zero_len(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  let mut i: usize = 0;
  while i < 32 {
    __ubeloer_volatile_write8(page + i, i as u8);
    i = i + 1;
  }
  // RFC 8439 section 2.4.2 nonce 000000000000004a00000000, initial counter 1.
  __ubeloer_volatile_write32(page + 32, 0);
  __ubeloer_volatile_write32(page + 36, 0x4A000000);
  __ubeloer_volatile_write32(page + 40, 0);

  // Plaintext at page+64: "Ladies and Gentlemen of the class of '99: If I
  // could offer you only one tip for the future, sunscreen would be it."
  __ubeloer_volatile_write64(page + 64, 0x612073656964614C);
  __ubeloer_volatile_write64(page + 72, 0x6C746E654720646E);
  __ubeloer_volatile_write64(page + 80, 0x20666F206E656D65);
  __ubeloer_volatile_write64(page + 88, 0x73616C6320656874);
  __ubeloer_volatile_write64(page + 96, 0x39392720666F2073);
  __ubeloer_volatile_write64(page + 104, 0x632049206649203A);
  __ubeloer_volatile_write64(page + 112, 0x66666F20646C756F);
  __ubeloer_volatile_write64(page + 120, 0x6F20756F79207265);
  __ubeloer_volatile_write64(page + 128, 0x20656E6F20796C6E);
  __ubeloer_volatile_write64(page + 136, 0x20726F6620706974);
  __ubeloer_volatile_write64(page + 144, 0x7574756620656874);
  __ubeloer_volatile_write64(page + 152, 0x736E7573202C6572);
  __ubeloer_volatile_write64(page + 160, 0x6F77206E65657263);
  __ubeloer_volatile_write64(page + 168, 0x6920656220646C75);
  __ubeloer_volatile_write8(page + 176, 0x74);
  __ubeloer_volatile_write8(page + 177, 0x2E);

  // Expected ciphertext at page+512.
  __ubeloer_volatile_write64(page + 512, 0x80F968259A352E6E);
  __ubeloer_volatile_write64(page + 520, 0x81690DDD2807BA41);
  __ubeloer_volatile_write64(page + 528, 0xC260431DEC7A7EE9);
  __ubeloer_volatile_write64(page + 536, 0x0BAE9FFDCCAF270A);
  __ubeloer_volatile_write64(page + 544, 0xAB334752C5651BF9);
  __ubeloer_volatile_write64(page + 552, 0x57B362CDAB3D598F);
  __ubeloer_volatile_write64(page + 560, 0xAB5251E624D63916);
  __ubeloer_volatile_write64(page + 568, 0xD861089F350C538F);
  __ubeloer_volatile_write64(page + 576, 0x616A0D50BF0DCA07);
  __ubeloer_volatile_write64(page + 584, 0x5EB6228A088EA356);
  __ubeloer_volatile_write64(page + 592, 0x06F8CC164D51BC52);
  __ubeloer_volatile_write64(page + 600, 0x363779B71AE98C81);
  __ubeloer_volatile_write64(page + 608, 0xE65BA374BF0BF95A);
  __ubeloer_volatile_write64(page + 616, 0x425E78F2ED8E0BB4);
  __ubeloer_volatile_write8(page + 624, 0x87);
  __ubeloer_volatile_write8(page + 625, 0x4D);

  std::chacha20::xor(page, page + 32, 1, page + 64, page + 256, 114);
  i = 0;
  while i < 114 {
    if (__ubeloer_volatile_read8(page + 256 + i) as u8) !=
       (__ubeloer_volatile_read8(page + 512 + i) as u8) { return 1; }
    i = i + 1;
  }

  // In-place encryption: output aliases input.
  i = 0;
  while i < 114 {
    __ubeloer_volatile_write8(page + 768 + i, (__ubeloer_volatile_read8(page + 64 + i) as u8) as u8);
    i = i + 1;
  }
  std::chacha20::xor(page, page + 32, 1, page + 768, page + 768, 114);
  i = 0;
  while i < 114 {
    if (__ubeloer_volatile_read8(page + 768 + i) as u8) !=
       (__ubeloer_volatile_read8(page + 512 + i) as u8) { return 2; }
    i = i + 1;
  }

  // Zero length writes nothing.
  __ubeloer_volatile_write8(page + 1024, 0x5A);
  std::chacha20::xor(page, page + 32, 1, page + 64, page + 1024, 0);
  if (__ubeloer_volatile_read8(page + 1024) as u8) != 0x5A { return 3; }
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
