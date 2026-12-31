#!/usr/bin/env python3
"""Option/Result equality is unsupported, including through references."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class OptionResultEquality(unittest.TestCase):
    def compile(self, root, source):
        src, exe = root / "case.ub", root / "case"
        src.write_text(source)
        exe.unlink(missing_ok=True)
        result = subprocess.run([str(COMPILER), str(src), str(exe)],
                                capture_output=True, text=True, timeout=30)
        return result, exe

    def test_unsupported_comparisons(self):
        prefix = """
fn some_value() -> Option<i32> { Some(1) }
fn ok_value() -> Result<i32, i32> { Ok(1) }
"""
        cases = [
            ("", "Some(1)", "Some(2)"),
            ("", "Ok(1)", "Ok(2)"),
            ("", "some_value()", "some_value()"),
            ("", "ok_value()", "ok_value()"),
            ("", "&Some(1)", "&Some(2)"),
            ("", "&Ok(1)", "&Ok(2)"),
            ("", "&some_value()", "&some_value()"),
            ("", "&ok_value()", "&ok_value()"),
            ("let x = Some(1); let y = Some(2); let a = &x; let b = &y;", "a", "b"),
            ("let x: Result<i32, i32> = Ok(1); let y: Result<i32, i32> = Ok(2); let a = &x; let b = &y;", "a", "b"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for setup, lhs, rhs in cases:
                for op in ("==", "!="):
                    with self.subTest(setup=setup, lhs=lhs, op=op):
                        source = prefix + f"fn main() -> i32 {{ {setup} if {lhs} {op} {rhs} {{ 1 }} else {{ 0 }} }}"
                        result, exe = self.compile(Path(tmp), source)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("Option and Result equality is unsupported", result.stderr)
                        self.assertFalse(exe.exists())

    def test_user_enum_discriminant_comparison(self):
        source = "enum E { A(i32), B } fn main() -> i32 { let a = E::A(1); let b = E::A(2); if a == b { 42 } else { 7 } }"
        with tempfile.TemporaryDirectory() as tmp:
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
