#!/usr/bin/env python3
"""Shared references cannot be passed as mutable references."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class MutableBorrow(unittest.TestCase):
    def compile(self, root, source):
        src, exe = root / "case.ub", root / "case"
        src.write_text(source)
        exe.unlink(missing_ok=True)
        result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                capture_output=True, text=True, timeout=30)
        return result, exe

    def test_shared_cannot_be_mutable(self):
        cases = {
            "direct": "let x = 1; f(&x); x",
            "binding": "let x = 1; let p = &x; f(p); x",
            "mutable-binding-shared": "let mut x = 1; let p = &x; f(p); x",
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, body in cases.items():
                with self.subTest(name=name):
                    source = "fn f(x: &mut i32) { *x = 42; } fn main() -> i32 { " + body + " }"
                    result, exe = self.compile(Path(tmp), source)
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertFalse(exe.exists())

    def test_mutable_and_shared_controls(self):
        source = """
fn set(x: &mut i32) { *x = 42; }
fn read(x: &i32) -> i32 { *x }
fn main() -> i32 {
    let mut x = 1;
    set(&mut x);
    read(&x)
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
