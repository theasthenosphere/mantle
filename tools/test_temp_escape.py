#!/usr/bin/env python3
"""Reject references to temporary values escaping a function."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class TemporaryEscape(unittest.TestCase):
    def compile(self, root, source):
        src, exe = root / "case.ub", root / "case"
        src.write_text(source)
        exe.unlink(missing_ok=True)
        result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                capture_output=True, text=True, timeout=30)
        return result, exe

    def test_temporary_escape_rejected(self):
        cases = {
            "expression": "fn bad(x: i32) -> &i32 { &(x + 1) } fn main() -> i32 { *bad(41) }",
            "call": "fn value() -> i32 { 42 } fn bad() -> &i32 { &value() } fn main() -> i32 { *bad() }",
            "local": "fn bad() -> &i32 { let x = 42; let p = &x; p } fn main() -> i32 { *bad() }",
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, source in cases.items():
                with self.subTest(name=name):
                    result, exe = self.compile(Path(tmp), source)
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertFalse(exe.exists())

    def test_parameter_reference_return(self):
        source = "fn identity(x: &i32) -> &i32 { x } fn main() -> i32 { let x = 42; *identity(&x) }"
        with tempfile.TemporaryDirectory() as tmp:
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
