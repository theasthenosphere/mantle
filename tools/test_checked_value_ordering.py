#!/usr/bin/env python3
"""Native check/full-compile matrix for bounded whole-value comparisons."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = os.environ.get("MANTLE_TEST_COMPILER", default_compiler())
PREFIX = """
struct Pair { x: i32 }
struct Holder { p: Pair, n: i32 }
struct OptHolder { v: Option<i32> }
struct ResHolder { v: Result<i32, i32> }
type Arr = [i32; 2];
type Opt = Option<i32>;
struct Wrap<T> { v: T }
enum E { A(i32), B }
fn arr() -> [i32; 2] { [1, 2] }
fn pair() -> Pair { Pair { x: 1 } }
fn optional() -> Option<i32> { Some(1) }
fn result() -> Result<i32, i32> { Ok(1) }
"""


class CheckedValueComparisons(unittest.TestCase):
    def compile(self, root, body):
        src, exe = root / "case.ub", root / "case"
        src.write_text(PREFIX + "fn main() -> i32 { " + body + " }")
        exe.unlink(missing_ok=True)
        check = subprocess.run([COMPILER, "--check", str(src)], capture_output=True,
                               text=True, timeout=30)
        result = subprocess.run([COMPILER, str(src), str(exe)], capture_output=True,
                                text=True, timeout=30)
        self.assertEqual(check.returncode == 0, result.returncode == 0,
                         f"check: {check.stderr}; compile: {result.stderr}")
        if result.returncode:
            self.assertEqual(check.stderr, result.stderr)
        return result, exe

    def test_whole_values_rejected(self):
        cases = [
            ("array literal", "", "[1, 2]", "[3, 4]", "aggregate"),
            ("tuple literal", "", "(1, 2)", "(3, 4)", "aggregate"),
            ("vector literal", "", "vec![1, 2]", "vec![3, 4]", "aggregate"),
            ("array local", "let a = [1, 2]; let b = [3, 4];", "a", "b", "aggregate"),
            ("tuple local", "let a = (1, 2); let b = (3, 4);", "a", "b", "aggregate"),
            ("vector local", "let a = vec![1]; let b = vec![2];", "a", "b", "aggregate"),
            ("struct local", "let a = Pair { x: 1 }; let b = Pair { x: 2 };", "a", "b", "aggregate"),
            ("array alias", "let a: Arr = [1, 2]; let b: Arr = [3, 4];", "a", "b", "aggregate"),
            ("array call", "", "arr()", "arr()", "aggregate"),
            ("struct call", "", "pair()", "pair()", "aggregate"),
            ("struct field", "let a = Holder { p: pair(), n: 1 };", "a.p", "a.p", "aggregate"),
            ("struct index", "let a = [pair()];", "a[0]", "a[0]", "aggregate"),
            ("nested vector", "let a: Vec<Vec<i32>> = vec![vec![1]];", "a[0]", "a[0]", "aggregate"),
            ("generic struct", "let a = Wrap { v: 1 };", "a", "a", "aggregate"),
            ("option alias", "let a: Opt = Some(1);", "a", "a", "Option and Result"),
            ("nested array", "let a = [[1, 2]];", "a[0]", "a[0]", "aggregate"),
            ("tuple field", "let a = ((1, 2), 3);", "a.0", "a.0", "aggregate"),
            ("reference", "let a = &[1, 2]; let b = &[3, 4];", "a", "b", "aggregate"),
            ("option literal", "", "Some(1)", "Some(2)", "Option and Result"),
            ("result call", "", "result()", "result()", "Option and Result"),
            ("option local", "let a = Some(1); let b = Some(2);", "a", "b", "Option and Result"),
            ("option reference", "let a = optional(); let b = &a;", "b", "b", "Option and Result"),
            ("option field", "let a = OptHolder { v: Some(1) };", "a.v", "a.v", "Option and Result"),
            ("result field", "let a = ResHolder { v: Ok(1) };", "a.v", "a.v", "Option and Result"),
            ("option index", "let a = [Some(1)];", "a[0]", "a[0]", "Option and Result"),
            ("option branch", "", "(if true { Some(1) } else { None })", "Some(2)", "Option and Result"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for name, setup, lhs, rhs, category in cases:
                for op in ("==", "!=", "<", "<=", ">", ">="):
                    with self.subTest(case=name, op=op):
                        r, exe = self.compile(Path(tmp), f"{setup} if {lhs} {op} {rhs} {{ 42 }} else {{ 7 }}")
                        self.assertNotEqual(r.returncode, 0, name)
                        operation = "equality" if op in ("==", "!=") else "ordering"
                        self.assertIn(f"{category} {operation} is unsupported", r.stderr)
                        self.assertFalse(exe.exists())

    def test_scalar_string_enum_controls(self):
        cases = [
            ("integer", "", "1", "2", [False, True, True, True, False, False]),
            ("field", "let a = Holder { p: pair(), n: 1 };", "a.n", "2", [False, True, True, True, False, False]),
            ("string literal", "", '"z"', '"a"', [False, True, False, False, True, True]),
            ("string prefix", "", '"a"', '"aa"', [False, True, True, True, False, False]),
            ("unicode", "", '"é".to_string()', '"猫".to_string()', [False, True, True, True, False, False]),
            ("string reference", 'let a = "z".to_string(); let b = "a".to_string();', "&a", "&b", [False, True, False, False, True, True]),
            ("enum variants", "", "E::A(1)", "E::B", [False, True, True, True, False, False]),
            ("string equal", "", '"abc".to_string()', '"abc".to_string()', [True, False, False, True, False, True]),
            ("enum discriminant", "", "E::A(1)", "E::A(2)", [True, False, False, True, False, True]),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for name, setup, lhs, rhs, expected in cases:
                for op, truth in zip(("==", "!=", "<", "<=", ">", ">="), expected):
                    with self.subTest(case=name, op=op):
                        r, exe = self.compile(Path(tmp), f"{setup} if {lhs} {op} {rhs} {{ 42 }} else {{ 7 }}")
                        self.assertEqual(r.returncode, 0, r.stderr)
                        self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42 if truth else 7)

    def test_string_operands_evaluated_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, exe = root / "side.ub", root / "side"
            for op, rhs in (("==", '"a"'), ("!=", '"b"'), ("<", '"b"'),
                            ("<=", '"a"'), (">", '"0"'), (">=", '"a"')):
                with self.subTest(op=op):
                    src.write_text('struct Holder { v: &str } '
                                   'fn make() -> Holder { print!("X"); Holder { v: "a" } } '
                                   f'fn main() -> i32 {{ if *make().v {op} {rhs} {{ 42 }} else {{ 7 }} }}')
                    exe.unlink(missing_ok=True)
                    r = subprocess.run([COMPILER, str(src), str(exe)], capture_output=True,
                                       text=True, timeout=30)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
                    self.assertEqual((run.stdout, run.returncode), ("X", 42))

    def test_boolean_operands_short_circuit(self):
        cases = (
            ("left(false) && right(true)", "L", 7),
            ("left(true) && right(true)", "LR", 42),
            ("left(true) || right(false)", "L", 42),
            ("left(false) || right(true)", "LR", 42),
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, exe = root / "boolean.ub", root / "boolean"
            for expr, stdout, code in cases:
                with self.subTest(expr=expr):
                    src.write_text('fn left(v: bool) -> bool { print!("L"); v } '
                                   'fn right(v: bool) -> bool { print!("R"); v } '
                                   f'fn main() -> i32 {{ if {expr} {{ 42 }} else {{ 7 }} }}')
                    exe.unlink(missing_ok=True)
                    check = subprocess.run([COMPILER, "--check", str(src)],
                                           capture_output=True, text=True, timeout=30)
                    self.assertEqual(check.returncode, 0, check.stderr)
                    build = subprocess.run([COMPILER, str(src), str(exe)],
                                           capture_output=True, text=True, timeout=30)
                    self.assertEqual(build.returncode, 0, build.stderr)
                    run = subprocess.run([str(exe)], capture_output=True, text=True, timeout=10)
                    self.assertEqual((run.stdout, run.returncode), (stdout, code))

    def test_mismatched_scalar_types_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            for lhs, rhs in (("1", "true"), ("1", '"x"')):
                for op in ("==", "!=", "<", "<=", ">", ">="):
                    with self.subTest(lhs=lhs, rhs=rhs, op=op):
                        r, exe = self.compile(Path(tmp), f"if {lhs} {op} {rhs} {{ 42 }} else {{ 7 }}")
                        self.assertNotEqual(r.returncode, 0)
                        self.assertIn("mismatched types", r.stderr)
                        self.assertFalse(exe.exists())

    def test_generic_comparisons_check_link_parity(self):
        # Some generic arguments cannot yet be specialized by the native
        # compiler. A successful check must never hide the resulting link error.
        cases = [
            ("scalar", "fn cmp<T>(a:T,b:T)->bool { a < b }",
             "if cmp(1,2) { 42 } else { 7 }", True),
            ("equal", "fn cmp<T>(a:T,b:T)->bool { a == b }",
             "if cmp(2,2) { 42 } else { 7 }", True),
            ("array", "fn cmp<T>(a:T,b:T)->bool { a < b }",
             "if cmp([1,2],[1,3]) { 42 } else { 7 }", False),
            ("option", "fn cmp<T>(a:T,b:T)->bool { a == b }",
             "if cmp(Some(1),Some(2)) { 7 } else { 42 }", False),
            ("string", "fn cmp<T>(a:T,b:T)->bool { a < b }",
             'if cmp("a","z") { 42 } else { 7 }', False),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, definition, body, supported in cases:
                with self.subTest(case=name):
                    src, exe = root / "generic.ub", root / "generic"
                    src.write_text(definition + " fn main()->i32 { " + body + " }")
                    exe.unlink(missing_ok=True)
                    check = subprocess.run([COMPILER, "--check", str(src)],
                                           capture_output=True, text=True, timeout=30)
                    build = subprocess.run([COMPILER, str(src), str(exe)],
                                           capture_output=True, text=True, timeout=30)
                    self.assertEqual(check.returncode == 0, supported, check.stderr)
                    self.assertEqual(build.returncode == 0, supported, build.stderr)
                    if supported:
                        self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)
                    else:
                        self.assertIn("unresolved symbol", check.stderr)
                        self.assertIn("unresolved symbol", build.stderr)
                        self.assertFalse(exe.exists())

    def test_generic_scalar_operator_matrix(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, exe = root / "scalar.ub", root / "scalar"
            for ty, a, b in (("integer", "1", "2"), ("bool", "false", "true"),
                             ("float", "1.0", "2.0")):
                for op, expected in zip(("==", "!=", "<", "<=", ">", ">="),
                                        (False, True, True, True, False, False)):
                    with self.subTest(type=ty, op=op):
                        src.write_text(
                            f"fn cmp<T>(a:T,b:T)->bool {{ a {op} b }} "
                            f"fn main()->i32 {{ if cmp({a},{b}) {{42}} else {{7}} }}"
                        )
                        exe.unlink(missing_ok=True)
                        check = subprocess.run([COMPILER, "--check", str(src)],
                                               capture_output=True, text=True, timeout=30)
                        self.assertEqual(check.returncode, 0, check.stderr)
                        build = subprocess.run([COMPILER, str(src), str(exe)],
                                               capture_output=True, text=True, timeout=30)
                        self.assertEqual(build.returncode, 0, build.stderr)
                        self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode,
                                         42 if expected else 7)

    def test_check_timings(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "timed.ub"
            src.write_text("fn main()->i32 { 42 }")
            check = subprocess.run([COMPILER, "--check", "--timings", str(src)],
                                   capture_output=True, text=True, timeout=30)
            self.assertEqual(check.returncode, 0, check.stderr)
            self.assertIn("anvil-timings: mode=check", check.stderr)
            self.assertIn("link=", check.stderr)
            self.assertIn("total=", check.stderr)


if __name__ == "__main__":
    unittest.main()
