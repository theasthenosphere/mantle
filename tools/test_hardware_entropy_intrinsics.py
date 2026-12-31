#!/usr/bin/env python3
"""Check RDRAND/RDSEED 32/64-bit hardware entropy intrinsics."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


def _has_rdrand():
    try:
        flags = Path("/proc/cpuinfo").read_text()
    except OSError:
        return False
    return "rdrand" in flags and "rdseed" in flags


class HardwareEntropyIntrinsics(unittest.TestCase):
    @unittest.skipUnless(_has_rdrand(), "CPU lacks rdrand/rdseed")
    def test_rdrand_and_rdseed_return_entropy(self):
        source = """
fn main() -> i32 {
  let a: u64 = __ubeloer_rdrand64();
  let b: u64 = __ubeloer_rdrand64();
  let c: u64 = __ubeloer_rdseed64();
  let d: u64 = __ubeloer_rdrand32();
  let e: u64 = __ubeloer_rdseed32();
  if (d >> 32) != 0 { return 1; }
  if (e >> 32) != 0 { return 2; }
  if a == b && b == c { return 3; }
  if (a ^ b) == 0 && (b ^ c) == 0 { return 4; }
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
