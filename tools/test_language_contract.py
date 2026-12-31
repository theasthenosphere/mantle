#!/usr/bin/env python3
"""Executable language and standard-library compatibility contracts."""
import os
import json
import sys
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


class LanguageContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def compile(self, source):
        src = self.root / "case.ub"
        out = self.root / "case"
        src.write_text(source)
        out.unlink(missing_ok=True)
        result = subprocess.run([str(COMPILER), str(src), str(out)],
                                capture_output=True, text=True, timeout=30)
        return result, out

    def test_unsupported_whole_aggregates_fail_closed(self):
        cases = {
            "array": "let a: [i32; 2] = [1, 2]; let b: [i32; 2] = [1, 2];",
            "tuple": "let a: (i32, i32) = (1, 2); let b: (i32, i32) = (1, 2);",
            "vector": "let a: Vec<i32> = vec![1, 2]; let b: Vec<i32> = vec![1, 2];",
            "struct": "let a = Pair { x: 1 }; let b = Pair { x: 2 };",
        }
        for name, setup in cases.items():
            for operator in ("==", "!="):
                with self.subTest(name=name, operator=operator):
                    source = ("struct Pair { x: i32 }\nfn main() -> i32 { "
                              + setup + f" if a {operator} b {{ 1 }} else {{ 0 }} }}")
                    result, out = self.compile(source)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("aggregate equality is unsupported", result.stderr)
                    self.assertFalse(out.exists())

    def test_aggregate_diagnostic_json(self):
        src = self.root / "case.ub"
        src.write_text("fn main() -> i32 { let a: [i32; 2] = [1, 2]; let b = a; if a == b { 1 } else { 0 } }")
        result = subprocess.run(
            [sys.executable, str(Path(__file__).with_name("ubeloer_compile.py")),
             str(src), "-o", str(self.root / "program"), "--compiler", str(COMPILER),
             "--diagnostics-format", "json"], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        report = json.loads(result.stdout)
        self.assertEqual(report["diagnostics"][0]["code"], "U2101")
        self.assertEqual(report["diagnostics"][0]["phase"], "compile")

    def test_projected_struct_equality_is_rejected(self):
        for operator in ("==", "!="):
            with self.subTest(operator=operator):
                source = ("struct Pair { x: i32 }\n"
                          "struct Outer { p: Pair }\n"
                          "fn main() -> i32 { let a = Outer { p: Pair { x: 1 } }; "
                          "let b = Outer { p: Pair { x: 2 } }; "
                          f"if a.p {operator} b.p {{ 1 }} else {{ 0 }} }}")
                result, out = self.compile(source)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("aggregate equality is unsupported", result.stderr)
                self.assertFalse(out.exists())

    def test_indexed_struct_equality_is_rejected(self):
        for operator in ("==", "!="):
            with self.subTest(operator=operator):
                source = ("struct Pair { x: i32 }\n"
                          "fn main() -> i32 { let a = [Pair { x: 1 }]; "
                          "let b = [Pair { x: 2 }]; "
                          f"if a[0] {operator} b[0] {{ 1 }} else {{ 0 }} }}")
                result, out = self.compile(source)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("aggregate equality is unsupported", result.stderr)
                self.assertFalse(out.exists())

    def test_vector_indexed_struct_equality_is_rejected(self):
        for operator in ("==", "!="):
            with self.subTest(operator=operator):
                source = ("struct Pair { x: i32 }\n"
                          "fn main() -> i32 { let a = vec![Pair { x: 1 }]; "
                          "let b = vec![Pair { x: 2 }]; "
                          f"if a[0] {operator} b[0] {{ 1 }} else {{ 0 }} }}")
                result, out = self.compile(source)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("aggregate equality is unsupported", result.stderr)
                self.assertFalse(out.exists())

    def test_nested_vector_struct_equality_is_rejected(self):
        for operator in ("==", "!="):
            with self.subTest(operator=operator):
                source = ("struct Pair { x: i32 }\n"
                          "fn main() -> i32 { let a: Vec<Vec<Pair>> = vec![vec![Pair { x: 1 }]]; "
                          "let b: Vec<Vec<Pair>> = vec![vec![Pair { x: 2 }]]; "
                          f"if a[0][0] {operator} b[0][0] {{ 1 }} else {{ 0 }} }}")
                result, out = self.compile(source)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("aggregate equality is unsupported", result.stderr)
                self.assertFalse(out.exists())

    def test_indexed_collections_are_rejected(self):
        cases = {
            "array": "let a = [[1, 2]]; let b = [[3, 4]];",
            "tuple": "let a = [(1, 2)]; let b = [(3, 4)];",
            "vector": "let a: Vec<Vec<i32>> = vec![vec![1, 2]]; let b: Vec<Vec<i32>> = vec![vec![3, 4]];",
        }
        for kind, setup in cases.items():
            for operator in ("==", "!="):
                with self.subTest(kind=kind, operator=operator):
                    source = ("fn main() -> i32 { " + setup +
                              f" if a[0] {operator} b[0] {{ 1 }} else {{ 0 }} }}")
                    result, out = self.compile(source)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("aggregate equality is unsupported", result.stderr)
                    self.assertFalse(out.exists())

    def test_field_collections_are_rejected(self):
        cases = {"array": ("[i32; 2]", "[1, 2]"),
                 "tuple": ("(i32, i32)", "(1, 2)"),
                 "vector": ("Vec<i32>", "vec![1, 2]")}
        for kind, (ty, value) in cases.items():
            for operator in ("==", "!="):
                with self.subTest(kind=kind, operator=operator):
                    source = (f"struct H {{ v: {ty} }}\nfn main() -> i32 {{ "
                              f"let a = H {{ v: {value} }}; let b = H {{ v: {value} }}; "
                              f"if a.v {operator} b.v {{ 1 }} else {{ 0 }} }}")
                    result, out = self.compile(source)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("aggregate equality is unsupported", result.stderr)
                    self.assertFalse(out.exists())

    def test_scalar_projections_and_library_values(self):
        source = r'''
fn main() -> i32 {
    let a_pair = Pair { x: 3 };
    let b_pair = Pair { x: 4 };
    if a_pair.x == b_pair.x { return 6; }
    let a: [i32; 2] = [3, 4];
    let b: [i32; 2] = [3, 5];
    if a[0] != b[0] || a[1] == b[1] { return 1; }
    let v: Vec<i32> = vec![1, 2, 3];
    if !v.contains(&2) || v.contains(&9) { return 2; }
    let s: String = String::from("猫é");
    if s.len() != 5 || s.chars().count() != 2 { return 3; }
    if !std::regex::Regex::new("^(猫|é)+$").is_match("猫é") { return 4; }
    if std::regex::Regex::new("^(猫|é)+$").is_match("猫x") { return 5; }
    42
}
'''
        result, out = self.compile("struct Pair { x: i32 }\n" + source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(subprocess.run([str(out)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
