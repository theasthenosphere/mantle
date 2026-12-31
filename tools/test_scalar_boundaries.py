#!/usr/bin/env python3
"""Scalar type boundaries must reject non-boolean conditions and wrong returns."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class ScalarBoundaries(unittest.TestCase):
    def compile(self, root, source):
        src, exe = root / "case.ub", root / "case"
        src.write_text(source)
        exe.unlink(missing_ok=True)
        result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                capture_output=True, text=True, timeout=30)
        return result, exe

    def test_invalid_boundaries(self):
        cases = {
            "explicit-return": "fn f() -> i32 { return true; } fn main() -> i32 { f() }",
            "tail-return": "fn f() -> bool { 3 } fn main() -> i32 { if f() { 42 } else { 1 } }",
            "if-condition": "fn main() -> i32 { if 2 { 42 } else { 1 } }",
            "while-condition": "fn main() -> i32 { while 0 { break; } 42 }",
            "negated-condition": "fn main() -> i32 { if !3 { 42 } else { 1 } }",
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, source in cases.items():
                with self.subTest(name=name):
                    result, exe = self.compile(Path(tmp), source)
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertFalse(exe.exists())

    def test_valid_scalar_boundaries(self):
        source = """
fn truth(x: i32) -> bool { return x > 0; }
fn value(x: i32) -> i32 { if truth(x) { 42 } else { 1 } }
fn main() -> i32 {
    let mut i: i32 = 0;
    while i < 2 { i = i + 1; }
    if truth(i) && !false { value(i) } else { 1 }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
