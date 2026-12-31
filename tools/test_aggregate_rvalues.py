#!/usr/bin/env python3
"""Aggregate comparisons must fail closed even for temporary values."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class AggregateRvalues(unittest.TestCase):
    def compile(self, root, source):
        src, exe = root / "case.ub", root / "case"
        src.write_text(source)
        exe.unlink(missing_ok=True)
        result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                capture_output=True, text=True, timeout=30)
        return result, exe

    def test_aggregate_temporaries_rejected(self):
        prefix = """
struct Pair { x: i32 }
fn arr() -> [i32; 2] { [1, 2] }
fn tup() -> (i32, i32) { (1, 2) }
fn pair() -> Pair { Pair { x: 1 } }
fn vecfn() -> Vec<i32> { vec![1, 2] }
"""
        operands = [
            ("[1, 2]", "[3, 4]"),
            ("(1, 2)", "(3, 4)"),
            ("vec![1, 2]", "vec![3, 4]"),
            ("arr()", "arr()"),
            ("tup()", "tup()"),
            ("pair()", "pair()"),
            ("vecfn()", "vecfn()"),
            ("(pair())", "(pair())"),
            ("{ [1, 2] }", "{ [3, 4] }"),
            ("(if true { [1, 2] } else { [3, 4] })", "[3, 4]"),
            ("arr()", "[3, 4]"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for left, right in operands:
                for op in ("==", "!="):
                    with self.subTest(left=left, right=right, op=op):
                        source = prefix + f"fn main() -> i32 {{ if {left} {op} {right} {{ 1 }} else {{ 0 }} }}"
                        result, exe = self.compile(Path(tmp), source)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("aggregate equality is unsupported", result.stderr)
                        self.assertFalse(exe.exists())

    def test_aggregate_references_rejected(self):
        prefix = "struct Pair { x: i32 } "
        cases = [
            ("let a = &[1, 2]; let b = &[3, 4];", "a", "b"),
            ("let p = Pair { x: 1 }; let q = Pair { x: 2 }; let a = &p; let b = &q;", "a", "b"),
            ("", "&[1, 2]", "&[3, 4]"),
            ("let a = &(1, 2); let b = &(3, 4);", "a", "b"),
            ("let a = &vec![1, 2]; let b = &vec![3, 4];", "a", "b"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for setup, left, right in cases:
                for op in ("==", "!="):
                    with self.subTest(setup=setup, left=left, op=op):
                        source = prefix + f"fn main() -> i32 {{ {setup} if {left} {op} {right} {{ 1 }} else {{ 0 }} }}"
                        result, exe = self.compile(Path(tmp), source)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("aggregate equality is unsupported", result.stderr)
                        self.assertFalse(exe.exists())

    def test_scalar_reference_comparison_remains_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = "fn main() -> i32 { let x = 3; let a = &x; let b = &x; if a == b { 42 } else { 7 } }"
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)

    def test_scalar_function_named_vec_remains_comparable(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = "fn vec() -> i32 { 3 } fn main() -> i32 { if vec() == vec() { 42 } else { 7 } }"
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)

    def test_scalar_string_enum_returns_remain_comparable(self):
        cases = [
            'fn value() -> i32 { 3 }',
            'fn value() -> String { "abc".to_string() }',
            'enum E { A, B } fn value() -> E { E::A }',
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for prefix in cases:
                for op, expected in (("==", 42), ("!=", 7)):
                    with self.subTest(prefix=prefix, op=op):
                        source = prefix + f" fn main() -> i32 {{ if value() {op} value() {{ 42 }} else {{ 7 }} }}"
                        result, exe = self.compile(Path(tmp), source)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, expected)


if __name__ == "__main__":
    unittest.main()
