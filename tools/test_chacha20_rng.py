#!/usr/bin/env python3
"""Check the stateful native Mantle ChaCha20 generator against a Python oracle."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


MASK32 = 0xFFFFFFFF


def _rotl32(value, shift):
    return ((value << shift) | (value >> (32 - shift))) & MASK32


def _quarter_round(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & MASK32
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & MASK32
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & MASK32
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & MASK32
    x[b] = _rotl32(x[b] ^ x[c], 7)


def _block(key, nonce, counter):
    state = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    state += [int.from_bytes(key[i:i + 4], "little") for i in range(0, 32, 4)]
    state += [counter]
    state += [int.from_bytes(nonce[i:i + 4], "little") for i in range(0, 12, 4)]
    working = state.copy()
    for _ in range(10):
        for indexes in (
            (0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
            (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14),
        ):
            _quarter_round(working, *indexes)
    return b"".join(
        ((working[i] + state[i]) & MASK32).to_bytes(4, "little")
        for i in range(16)
    )


def _stream(key, nonce, counter, length):
    out = bytearray()
    while len(out) < length:
        block_counter = counter + (len(out) // 64)
        if block_counter > MASK32:
            raise ValueError("ChaCha20 counter exhausted")
        out.extend(_block(key, nonce, block_counter))
    return bytes(out[:length])


class ChaCha20Rng(unittest.TestCase):
    def test_stateful_stream_chunking_exhaustion_and_zeroize(self):
        key = bytes(range(32))
        nonce = bytes.fromhex("000000090000004a00000000")
        expected = _stream(key, nonce, 1, 114)
        expected_setup = "\n".join(
            f"  __ubeloer_volatile_write8(page + {2048 + i}, {byte});"
            for i, byte in enumerate(expected)
        )
        source = f"""
fn main() -> i32 {{
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  let key = page;
  let nonce = page + 32;
  let state_a = page + 128;
  let state_b = page + 256;
  let state_end = page + 384;
  let state_bad = page + 512;
  let out_a = page + 1024;
  let out_b = page + 1280;
  let expected_addr = page + 2048;
  if std::chacha20_rng::state_bytes() != 124 {{ return 1; }}

  let mut i: usize = 0;
  while i < 32 {{
    __ubeloer_volatile_write8(key + i, i as u8);
    i = i + 1;
  }}
  __ubeloer_volatile_write32(nonce, 0x09000000);
  __ubeloer_volatile_write32(nonce + 4, 0x4A000000);
  __ubeloer_volatile_write32(nonce + 8, 0);
{expected_setup}

  if std::chacha20_rng::init(state_a, key, nonce, 1) == false {{ return 2; }}
  if std::chacha20_rng::fill(state_a, out_a, 114) == false {{ return 3; }}
  if std::chacha20_rng::init(state_b, key, nonce, 1) == false {{ return 4; }}
  if std::chacha20_rng::fill(state_b, out_b, 17) == false {{ return 5; }}
  if std::chacha20_rng::fill(state_b, out_b + 17, 47) == false {{ return 6; }}
  if std::chacha20_rng::fill(state_b, out_b + 64, 50) == false {{ return 7; }}
  i = 0;
  while i < 114 {{
    if __ubeloer_volatile_read8(out_a + i) != __ubeloer_volatile_read8(expected_addr + i) {{ return 8; }}
    if __ubeloer_volatile_read8(out_b + i) != __ubeloer_volatile_read8(expected_addr + i) {{ return 9; }}
    i = i + 1;
  }}

  __ubeloer_volatile_write8(page + 1600, 0x5A);
  if std::chacha20_rng::fill(state_a, page + 1600, 0) == false {{ return 10; }}
  if __ubeloer_volatile_read8(page + 1600) != 0x5A {{ return 11; }}
  if std::chacha20_rng::fill(state_a, page + 1601, 1) == false {{ return 12; }}
  if std::chacha20_rng::fill(state_b, page + 1602, 1) == false {{ return 13; }}
  if __ubeloer_volatile_read8(page + 1601) != __ubeloer_volatile_read8(page + 1602) {{ return 14; }}

  if std::chacha20_rng::init(state_end, key, nonce, 0xFFFFFFFFu64) == false {{ return 15; }}
  i = 0;
  while i < 65 {{
    __ubeloer_volatile_write8(page + 1700 + i, 0xA5);
    i = i + 1;
  }}
  if std::chacha20_rng::fill(state_end, page + 1700, 65) != false {{ return 16; }}
  i = 0;
  while i < 65 {{
    if __ubeloer_volatile_read8(page + 1700 + i) != 0xA5 {{ return 17; }}
    i = i + 1;
  }}
  if std::chacha20_rng::fill(state_end, page + 1800, 1) == false {{ return 18; }}
  if std::chacha20_rng::fill(state_end, page + 1801, 63) == false {{ return 19; }}
  __ubeloer_volatile_write8(page + 1864, 0x3C);
  if std::chacha20_rng::fill(state_end, page + 1864, 1) != false {{ return 20; }}
  if __ubeloer_volatile_read8(page + 1864) != 0x3C {{ return 21; }}

  __ubeloer_volatile_write8(state_bad, 0x69);
  if std::chacha20_rng::init(state_bad, key, nonce, 0x100000000u64) != false {{ return 22; }}
  if __ubeloer_volatile_read8(state_bad) != 0x69 {{ return 23; }}
  if std::chacha20_rng::fill(state_bad, page + 1900, 1) != false {{ return 24; }}

  std::chacha20_rng::zeroize(state_a);
  if std::chacha20_rng::fill(state_a, page + 1900, 1) != false {{ return 25; }}
  i = 0;
  while i < 124 {{
    if __ubeloer_volatile_read8(state_a + i) != 0 {{ return 26; }}
    i = i + 1;
  }}
  std::chacha20_rng::zeroize(state_b);
  std::chacha20_rng::zeroize(state_end);
  42
}}
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "case.ub"
            exe = root / "case"
            src.write_text(source)
            result = subprocess.run(
                [str(COMPILER), str(src), str(exe)],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 42, run.stderr)


if __name__ == "__main__":
    unittest.main()
