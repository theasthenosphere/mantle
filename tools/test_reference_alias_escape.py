#!/usr/bin/env python3
"""Check local-reference provenance through aliases, casts, and unwraps."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from ubeloer_compile import default_compiler

COMPILER = Path(os.environ.get("UBELOER_TEST_COMPILER", default_compiler()))


class ReferenceAliasEscape(unittest.TestCase):
    def compile(self, root, source):
        src, exe = root / "case.ub", root / "case"
        src.write_text(source)
        exe.unlink(missing_ok=True)
        result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                capture_output=True, text=True, timeout=30)
        return result, exe

    def test_local_alias_and_aggregate_escapes_rejected(self):
        cases = {
            "deref-ref-alias": "fn bad() -> &i32 { let x = 42; let r = &x; *&r }",
            "deref-ref-chain": "fn bad() -> &i32 { let x = 42; let r = &x; let rr = &r; *rr }",
            "cast-ref": "fn bad() -> &i32 { let x = 42; let r = &x as &i32; r }",
            "option-unwrap": "fn bad() -> &i32 { let x = 42; let o = Some(&x); o.unwrap() }",
            "option-expect": "fn bad() -> &i32 { let x = 42; let o = Some(&x); o.expect(\"x\") }",
            "option-question": "fn bad() -> Option<&i32> { let x = 42; let o = Some(&x); Some(o?) }",
            "call-aggregate": (
                "fn pair(x: &i32) -> (&i32, i32) { (x, 1) } "
                "fn bad() -> &i32 { let x = 42; let (p, _) = pair(&x); p }"
            ),
            "vec-get-unwrap": (
                "fn bad() -> &i32 { let x = 42; let v = vec![&x]; v.get(0).unwrap() }"
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for name, source in cases.items():
                with self.subTest(name=name):
                    result, exe = self.compile(Path(tmp), source + " fn main() -> i32 { 0 }")
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertIn("E0515", result.stderr)
                    self.assertFalse(exe.exists())

    def test_borrowed_alias_and_unwrap_controls_work(self):
        source = """
fn deref_ok(x: &i32) -> &i32 { let r = x; *&r }
fn cast_ok(x: &i32) -> &i32 { let r = x as &i32; r }
fn unwrap_ok(x: &i32) -> &i32 { let o = Some(x); o.unwrap() }
fn question_ok(x: &i32) -> Option<&i32> { let o = Some(x); Some(o?) }
fn pair_ok(x: &i32) -> (&i32, i32) { (x, 1) }
fn vec_ok(v: &Vec<&i32>) -> &i32 { v.get(0).unwrap() }
fn main() -> i32 {
    let x = 42;
    let (p, n) = pair_ok(&x);
    let q = match question_ok(&x) { Some(v) => *v, None => 0 };
    let vec = vec![&x];
    if *cast_ok(&x) + *unwrap_ok(&x) + *p + q + *vec_ok(&vec) + n == 211 {
        42
    } else { 1 }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
