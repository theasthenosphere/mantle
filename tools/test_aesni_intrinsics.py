#!/usr/bin/env python3
"""Check AES-NI round intrinsics against the FIPS-197 AES-128 vector."""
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


class AesNiRoundIntrinsics(unittest.TestCase):
    @unittest.skipUnless(_has_flags("aes"), "CPU lacks aes (AES-NI)")
    def test_fips197_aes128_encrypt_and_decrypt(self):
        source = """
fn xor16(a: usize, b: usize, out: usize) {
  let mut i: usize = 0;
  while i < 16 {
    let x: u8 = __ubeloer_volatile_read8(a + i) as u8;
    let y: u8 = __ubeloer_volatile_read8(b + i) as u8;
    __ubeloer_volatile_write8(out + i, (x ^ y) as u8);
    i = i + 1;
  }
}

fn matches16(a: usize, b: usize) -> bool {
  let mut i: usize = 0;
  while i < 16 {
    if (__ubeloer_volatile_read8(a + i) as u8) != (__ubeloer_volatile_read8(b + i) as u8) {
      return false;
    }
    i = i + 1;
  }
  true
}

fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  // FIPS-197 Appendix A.1 AES-128 key schedule at page+0..175.
  __ubeloer_volatile_write64(page + 0, 0x0706050403020100);
  __ubeloer_volatile_write64(page + 8, 0x0F0E0D0C0B0A0908);
  __ubeloer_volatile_write64(page + 16, 0xFA72AFD2FD74AAD6);
  __ubeloer_volatile_write64(page + 24, 0xFE76ABD6F178A6DA);
  __ubeloer_volatile_write64(page + 32, 0xF1BD3D640BCF92B6);
  __ubeloer_volatile_write64(page + 40, 0xFEB3306800C59BBE);
  __ubeloer_volatile_write64(page + 48, 0xBFC9C2D24E74FFB6);
  __ubeloer_volatile_write64(page + 56, 0x41BF6904BF0C596C);
  __ubeloer_volatile_write64(page + 64, 0x033E3595BCF7F747);
  __ubeloer_volatile_write64(page + 72, 0xFD8D05FDBC326CF9);
  __ubeloer_volatile_write64(page + 80, 0xEB9D9FA9E8A3AA3C);
  __ubeloer_volatile_write64(page + 88, 0xAA22F6AD57AFF350);
  __ubeloer_volatile_write64(page + 96, 0x9692A6F77D0F395E);
  __ubeloer_volatile_write64(page + 104, 0x6B1FA30AC13D55A7);
  __ubeloer_volatile_write64(page + 112, 0x8CE25FE31A70F914);
  __ubeloer_volatile_write64(page + 120, 0x26C0A94E4DDF0A44);
  __ubeloer_volatile_write64(page + 128, 0xB9651CA435874347);
  __ubeloer_volatile_write64(page + 136, 0xD27ABFAEF4BA16E0);
  __ubeloer_volatile_write64(page + 144, 0x685785F0D1329954);
  __ubeloer_volatile_write64(page + 152, 0x4E972CBE9CED9310);
  __ubeloer_volatile_write64(page + 160, 0x174A94E37F1D1113);
  __ubeloer_volatile_write64(page + 168, 0xC5302B4D8BA707F3);
  // FIPS-197 plaintext 00112233445566778899aabbccddeeff.
  __ubeloer_volatile_write64(page + 256, 0x7766554433221100);
  __ubeloer_volatile_write64(page + 264, 0xFFEEDDCCBBAA9988);
  // FIPS-197 ciphertext 69c4e0d86a7b0430d8cdb78070b4c55a.
  __ubeloer_volatile_write64(page + 272, 0x30047B6AD8E0C469);
  __ubeloer_volatile_write64(page + 280, 0x5AC5B47080B7CDD8);

  let state: usize = page + 512;
  let imc_key: usize = page + 544;
  // Encrypt: AddRoundKey(0), 9x aesenc, aesenclast.
  xor16(page + 256, page + 0, state);
  let mut r: usize = 1;
  while r <= 9 {
    __ubeloer_aesenc(state, page + r * 16, state);
    r = r + 1;
  }
  __ubeloer_aesenclast(state, page + 160, state);
  if !matches16(state, page + 272) { return 1; }

  // Decrypt with equivalent inverse cipher: aesimc round keys + aesdec.
  xor16(page + 272, page + 160, state);
  let mut d: usize = 9;
  while d >= 1 {
    __ubeloer_aesimc(page + d * 16, imc_key);
    __ubeloer_aesdec(state, imc_key, state);
    d = d - 1;
  }
  __ubeloer_aesdeclast(state, page + 0, state);
  if !matches16(state, page + 256) { return 2; }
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
