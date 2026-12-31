#!/usr/bin/env python3
"""Check RDTSCP and cache-line management OS intrinsics."""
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


class OsCacheTscIntrinsics(unittest.TestCase):
    def _run(self, source):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "case.ub"
            exe = root / "case"
            src.write_text(source)
            result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            return subprocess.run([str(exe)], timeout=10).returncode

    @unittest.skipUnless(_has_flags("rdtscp"), "CPU lacks rdtscp")
    def test_rdtscp_monotonic_nonzero(self):
        source = """
fn main() -> i32 {
  let t1: u64 = __ubeloer_rdtscp();
  let t2: u64 = __ubeloer_rdtscp();
  if t1 == 0 { return 1; }
  if t2 < t1 { return 2; }
  42
}
"""
        self.assertEqual(self._run(source), 42)

    @unittest.skipUnless(_has_flags("clflushopt", "clwb"),
                         "CPU lacks clflushopt/clwb")
    def test_cache_flush_family_preserves_data(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 4096, 3, 34, -1, 0) as usize;
  __ubeloer_volatile_write64(page, 0x1122334455667788);
  __ubeloer_volatile_write64(page + 64, 0x99AABBCCDDEEFF00);
  __ubeloer_volatile_write64(page + 128, 0x0102030405060708);
  __ubeloer_clflush(page);
  __ubeloer_clflushopt(page + 64);
  __ubeloer_clwb(page + 128);
  __ubeloer_mfence();
  if __ubeloer_volatile_read64(page) != 0x1122334455667788 { return 1; }
  if __ubeloer_volatile_read64(page + 64) != 0x99AABBCCDDEEFF00 { return 2; }
  if __ubeloer_volatile_read64(page + 128) != 0x0102030405060708 { return 3; }
  42
}
"""
        self.assertEqual(self._run(source), 42)


if __name__ == "__main__":
    unittest.main()
