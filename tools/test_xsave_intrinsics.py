#!/usr/bin/env python3
"""Check XSAVE/XRSTOR state-context intrinsics execute on aligned buffers."""
import os
from pathlib import Path
import re
import shutil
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


class XsaveIntrinsics(unittest.TestCase):
    @unittest.skipUnless(_has_flags("xsave", "avx"),
                         "CPU/OS lacks XSAVE with OS-enabled XCR0")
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

    @unittest.skipUnless(_has_flags("xsave", "avx") and shutil.which("objdump"),
                         "CPU/OS lacks XSAVE or objdump is unavailable")
    def test_helpers_load_xcr0_before_state_instruction(self):
        source = """
fn main() -> i32 {
  let page = __ubeloer_syscall6(9, 0, 8192, 3, 34, -1, 0) as usize;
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
            disassembly = subprocess.check_output(
                ["objdump", "-d", "-Mintel", str(exe)], text=True)
        for name, instruction in (("__ubeloer_xsave", "xsave"),
                                  ("__ubeloer_xrstor", "xrstor")):
            match = re.search(r"^[0-9a-f]+ <%s>:$" % re.escape(name),
                              disassembly, re.M)
            self.assertIsNotNone(match, name)
            block = []
            for line in disassembly[match.end():].splitlines():
                if re.match(r"^[0-9a-f]+ <.*>:$", line.strip()):
                    break
                block.append(line)
            body = "\n".join(block)
            self.assertIn("xgetbv", body, name)
            self.assertIn(instruction, body, name)
            self.assertLess(body.index("xgetbv"), body.index(instruction), name)


if __name__ == "__main__":
    unittest.main()
