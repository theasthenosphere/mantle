#!/usr/bin/env python3
"""Check XSAVE/XRSTOR state-context intrinsics execute on aligned buffers."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from ubeloer_compile import default_compiler

COMPILER = Path(os.environ.get("UBELOER_TEST_COMPILER", default_compiler()))


def _has_flags(*flags):
    try:
        text = Path("/proc/cpuinfo").read_text()
    except OSError:
        return False
    return all(flag in text for flag in flags)


class XsaveIntrinsics(unittest.TestCase):
    @unittest.skipUnless(_has_flags("xsave"), "CPU lacks xsave")
    def test_xsave_xrstor_aligned_buffer(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 8192, 3, 34, -1, 0) as usize;
  if (page & 63) != 0 { return 1; }
  let xcr0: u64 = __ubeloer_xgetbv(0);
  if xcr0 == 0 { return 2; }
  __ubeloer_xsave(page);
  __ubeloer_xrstor(page);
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
