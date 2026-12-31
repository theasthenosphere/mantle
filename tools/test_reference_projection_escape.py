#!/usr/bin/env python3
"""Check reference provenance through aggregate projections."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class ReferenceProjectionEscape(unittest.TestCase):
    def compile(self, root, source):
        src, exe = root / "case.ub", root / "case"
        src.write_text(source)
        exe.unlink(missing_ok=True)
        result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                capture_output=True, text=True, timeout=30)
        return result, exe

    def test_local_projections_rejected(self):
        cases = {
            "array": "fn bad() -> &i32 { let x = 42; let a = [&x]; a[0] }",
            "tuple": "fn bad() -> &i32 { let x = 42; let t = (&x, 1); t.0 }",
            "field": "struct S { p: &i32 } fn bad() -> &i32 { let x = 42; let s = S { p: &x }; s.p }",
            "match": "fn bad() -> &i32 { let x = 42; let o = Some(&x); match o { Some(p) => p, None => &0 } }",
            "direct-array": "fn bad() -> &i32 { let x = 42; [&x][0] }",
            "direct-field": "struct S { p: &i32 } fn bad() -> &i32 { let x = 42; S { p: &x }.p }",
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, source in cases.items():
                with self.subTest(name=name):
                    result, exe = self.compile(Path(tmp), source + " fn main() -> i32 { 0 }")
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("E0515", result.stderr)
                    self.assertFalse(exe.exists())

    def test_borrowed_projections_work(self):
        source = """
struct S { p: &i32 }
fn arr(x: &i32) -> &i32 { let a = [x]; a[0] }
fn tup(x: &i32) -> &i32 { let t = (x, 1); t.0 }
fn field(x: &i32) -> &i32 { let s = S { p: x }; s.p }
fn opt(x: &i32) -> &i32 { let o = Some(x); match o { Some(p) => p, None => &0 } }
fn main() -> i32 {
    let x = 42;
    if *arr(&x) + *tup(&x) + *field(&x) + *opt(&x) == 168 { 42 } else { 1 }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
