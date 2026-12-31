#!/usr/bin/env python3
"""Concrete scalar assignments and reference arguments preserve type boundaries."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class AssignmentTypes(unittest.TestCase):
    def compile(self, root, source):
        src, exe = root / "case.ub", root / "case"
        src.write_text(source)
        exe.unlink(missing_ok=True)
        result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                capture_output=True, text=True, timeout=30)
        return result, exe

    def test_invalid_boundaries(self):
        cases = {
            "assign-int-to-bool": "fn main() -> i32 { let mut x: bool = false; x = 2; 42 }",
            "assign-bool-to-int": "fn main() -> i32 { let mut x: i32 = 1; x = true; x }",
            "value-to-ref": "fn f(x: &i32) -> i32 { *x } fn main() -> i32 { f(42) }",
            "ref-to-value": "fn f(x: i32) -> i32 { x } fn main() -> i32 { let x = 42; f(&x) }",
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, source in cases.items():
                with self.subTest(name=name):
                    result, exe = self.compile(Path(tmp), source)
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertFalse(exe.exists())

    def test_valid_assignments_and_borrows(self):
        source = """
fn read(x: &i32) -> i32 { *x }
fn main() -> i32 {
    let mut x: i32 = 40;
    let mut flag: bool = false;
    x = x + 2;
    flag = true;
    if flag { read(&x) } else { 1 }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
