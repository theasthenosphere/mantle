#!/usr/bin/env python3
"""Check ring-0 privileged control/cache/trap intrinsic encodings."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


def _helper_block(disassembly, name):
    m = re.search(r"^[0-9a-f]+ <%s>:$" % re.escape(name), disassembly, re.M)
    if not m:
        raise AssertionError("missing helper %s" % name)
    lines = []
    for line in disassembly[m.end():].splitlines():
        if re.match(r"^[0-9a-f]+ <.*>:$", line.strip()):
            break
        lines.append(line)
    return "\n".join(lines)


class OsPrivilegedIntrinsics(unittest.TestCase):
    @unittest.skipUnless(shutil.which("objdump"), "objdump unavailable")
    def test_privileged_body_encodings(self):
        source = """
fn probe() {
  __ubeloer_clac();
  __ubeloer_stac();
  __ubeloer_invd();
  __ubeloer_wbinvd();
  __ubeloer_rdpmc(7);
  __ubeloer_ud2();
}
fn main() -> i32 { 42 }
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
        expected = {
            "__ubeloer_clac": r"\bclac\b",
            "__ubeloer_stac": r"\bstac\b",
            "__ubeloer_invd": r"\binvd\b",
            "__ubeloer_wbinvd": r"\bwbinvd\b",
            "__ubeloer_rdpmc": r"\brdpmc\b",
            "__ubeloer_ud2": r"\bud2\b",
        }
        for name, pattern in expected.items():
            block = _helper_block(disassembly, name)
            self.assertRegex(block, pattern, name)
        rdpmc = _helper_block(disassembly, "__ubeloer_rdpmc")
        self.assertRegex(rdpmc, r"\bmov\s+ecx,edi\b")
        self.assertRegex(rdpmc, r"\bshl\s+rdx,0x20\b")
        self.assertRegex(rdpmc, r"\bor\s+rax,rdx\b")


if __name__ == "__main__":
    unittest.main()
