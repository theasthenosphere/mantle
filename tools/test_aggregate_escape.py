#!/usr/bin/env python3
"""Reject local references escaping inside aggregate return values."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class AggregateReferenceEscape(unittest.TestCase):
    def compile(self, root, source):
        src, exe = root / "case.ub", root / "case"
        src.write_text(source)
        exe.unlink(missing_ok=True)
        result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                capture_output=True, text=True, timeout=30)
        return result, exe

    def test_local_reference_aggregates_rejected(self):
        cases = {
            "option": (
                "fn bad() -> Option<&i32> { let x = 42; Some(&x) } "
                "fn main() -> i32 { match bad() { Some(v) => *v, None => 0 } }"
            ),
            "tuple": (
                "fn bad() -> (&i32, i32) { let x = 42; (&x, 1) } "
                "fn main() -> i32 { let (p, n) = bad(); *p + n }"
            ),
            "struct-field": (
                "struct S { p: &i32, n: i32 } "
                "fn bad() -> S { let x = 42; S { p: &x, n: 1 } } "
                "fn main() -> i32 { let s = bad(); *s.p + s.n }"
            ),
            "array": (
                "fn bad() -> [&i32; 1] { let x = 42; [&x] } "
                "fn main() -> i32 { let a = bad(); *a[0] }"
            ),
            "enum-variant": (
                "enum E { A(&i32), B } "
                "fn bad() -> E { let x = 42; E::A(&x) } "
                "fn main() -> i32 { match bad() { E::A(p) => *p, E::B => 0 } }"
            ),
            "nested-binding": (
                "fn bad() -> Option<(&i32, i32)> { "
                "let x = 42; let p = &x; let t = (p, 1); Some(t) } "
                "fn main() -> i32 { match bad() { Some(t) => *t.0 + t.1, None => 0 } }"
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, source in cases.items():
                with self.subTest(name=name):
                    result, exe = self.compile(Path(tmp), source)
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertFalse(exe.exists())

    def test_borrowed_parameter_aggregates(self):
        source = """
struct S { p: &i32, n: i32 }
enum E { A(&i32), B }
fn opt(x: &i32) -> Option<&i32> { Some(x) }
fn tup(x: &i32) -> (&i32, i32) { (x, 1) }
fn arr(x: &i32) -> [&i32; 1] { [x] }
fn st(x: &i32) -> S { S { p: x, n: 1 } }
fn variant(x: &i32) -> E { E::A(x) }
fn lit() -> Option<&i32> { Some(&42) }
fn main() -> i32 {
    let x = 42;
    let a = match opt(&x) { Some(v) => *v, None => 0 };
    let (b, _) = tup(&x);
    let c = *arr(&x)[0];
    let s = st(&x);
    let d = *s.p;
    let e = match variant(&x) { E::A(p) => *p, E::B => 0 };
    let f = match lit() { Some(v) => *v, None => 0 };
    if a + *b + c + d + e == 210 && f == 42 { 42 } else { 1 }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
