#!/usr/bin/env python3
"""Check local-reference provenance through aliases, casts, and unwraps."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from mantle_compile import default_compiler

COMPILER = Path(os.environ.get("MANTLE_TEST_COMPILER", os.environ.get("UBELOER_TEST_COMPILER", default_compiler())))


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
            "string-as-str": (
                "fn bad() -> &str { let s = String::from(\"hi\"); s.as_str() }"
            ),
            "string-get-range": (
                "fn bad() -> Option<&str> { let s = String::from(\"hi\"); s.get(0..1) }"
            ),
            "string-as-bytes": (
                "fn bad() -> &[u8] { let s = String::from(\"hi\"); s.as_bytes() }"
            ),
            "string-trim": (
                "fn bad() -> &str { let s = String::from(\" hi \"); s.trim() }"
            ),
            "string-strip-prefix": (
                "fn bad() -> &str { let s = String::from(\"hi\"); s.strip_prefix(\"h\").unwrap() }"
            ),
            "string-get-full": (
                "fn bad() -> Option<&str> { let s = String::from(\"hi\"); s.get(..) }"
            ),
            "vec-string-get": (
                "fn bad() -> Option<&String> { let v = vec![String::from(\"hi\")]; v.get(0) }"
            ),
            "local-array-ref-index": (
                "fn bad() -> &i32 { let a = [1, 2]; let r = &a; &r[0] }"
            ),
            "for-array-ref-return": (
                "fn bad() -> &i32 { let x = 42; let a = [&x]; "
                "for p in a.iter() { return p; } &0 }"
            ),
            "method-chain-as-str-get": (
                "fn bad() -> Option<&str> { let s = String::from(\"hi\"); "
                "s.as_str().get(0..1) }"
            ),
            "method-chain-trim-as-str": (
                "fn bad() -> &str { let s = String::from(\" hi \"); s.trim().as_str() }"
            ),
            "box-deref-return": (
                "fn bad() -> &i32 { let b = Box::new(42); &*b }"
            ),
            "loop-break-ref": (
                "fn bad() -> &i32 { let x = 42; let r = loop { break &x; }; r }"
            ),
            "loop-break-let-ref": (
                "fn bad() -> &i32 { let x = 42; loop { let r = &x; break r; } }"
            ),
            "assign-tuple-field-ref": (
                "fn bad() -> &i32 { let x = 42; let mut t = (&0, 0); t.0 = &x; t.0 }"
            ),
            "assign-struct-field-ref": (
                "struct S { p: &i32 } fn bad() -> &i32 { let x = 42; "
                "let mut s = S { p: &0 }; s.p = &x; s.p }"
            ),
            "assign-array-elem-ref": (
                "fn bad() -> &i32 { let x = 42; let mut a = [&0, &0]; a[0] = &x; a[0] }"
            ),
            "assign-ref-struct-field": (
                "struct S { p: &i32 } fn bad() -> &i32 { let x = 42; "
                "let mut s = S { p: &0 }; let r = &mut s; r.p = &x; s.p }"
            ),
            "assign-deref-ref-struct-field": (
                "struct S { p: &i32 } fn bad() -> &i32 { let x = 42; "
                "let mut s = S { p: &0 }; let r = &mut s; (*r).p = &x; s.p }"
            ),
            "assign-ref-tuple-field": (
                "fn bad() -> &i32 { let x = 42; let mut t = (&0,); let r = &mut t; r.0 = &x; t.0 }"
            ),
            "assign-ref-array-elem": (
                "fn bad() -> &i32 { let x = 42; let mut a = [&0]; let r = &mut a; r[0] = &x; a[0] }"
            ),
            "assign-deref-ref-array-elem": (
                "fn bad() -> &i32 { let x = 42; let mut a = [&0]; let r = &mut a; (*r)[0] = &x; a[0] }"
            ),
            "vec-pop-local-ref": (
                "fn bad() -> &i32 { let x = 42; let v = vec![&x]; v.pop().unwrap() }"
            ),
            "array-slice-return": (
                "fn bad() -> &[i32] { let a = [1, 2]; &a[..] }"
            ),
            "array-range-slice-return": (
                "fn bad() -> &[i32] { let a = [1, 2]; &a[0..1] }"
            ),
            "vec-slice-return": (
                "fn bad() -> &[i32] { let v = vec![1, 2]; &v[..] }"
            ),
            "string-index-slice-return": (
                "fn bad() -> &str { let s = String::from(\"hi\"); &s[..] }"
            ),
            "vec-push-local-ref-index": (
                "fn bad() -> &i32 { let x = 42; let mut v = Vec::new(); v.push(&x); v[0] }"
            ),
            "vec-push-local-ref-return": (
                "fn bad() -> Vec<&i32> { let x = 42; let mut v = Vec::new(); v.push(&x); v }"
            ),
            "string-as-ref-return": (
                "fn bad() -> &str { let s = String::from(\"hi\"); s.as_ref() }"
            ),
            "vec-as-ref-return": (
                "fn bad() -> &[i32] { let v = vec![1, 2]; v.as_ref() }"
            ),
            "box-as-ref-return": (
                "fn bad() -> &i32 { let b = Box::new(42); b.as_ref() }"
            ),
            "deref-method-as-str-return": (
                "fn bad() -> &str { let s = String::from(\"hi\"); let r = &s; (*r).as_str() }"
            ),
            "deref-method-as-bytes-return": (
                "fn bad() -> &[u8] { let s = String::from(\"hi\"); let r = &s; (*r).as_bytes() }"
            ),
            "option-as-deref-return": (
                "fn bad() -> Option<&str> { let s = String::from(\"hi\"); let o = Some(s); o.as_deref() }"
            ),
            "vec-insert-local-ref-index": (
                "fn bad() -> &i32 { let x = 42; let mut v = Vec::new(); v.insert(0, &x); v[0] }"
            ),
            "vec-insert-local-ref-return": (
                "fn bad() -> Vec<&i32> { let x = 42; let mut v = Vec::new(); v.insert(0, &x); v }"
            ),
            "vec-extend-local-ref-index": (
                "fn bad() -> &i32 { let x = 42; let mut v = Vec::new(); v.extend([&x]); v[0] }"
            ),
            "hashmap-insert-local-ref-return": (
                "fn bad() -> HashMap<String, &i32> { let x = 42; let mut m = HashMap::new(); "
                "m.insert(String::from(\"k\"), &x); m }"
            ),
            "vec-push-through-ref-return": (
                "fn bad() -> Vec<&i32> { let x = 42; let mut v = Vec::new(); "
                "let r = &mut v; r.push(&x); v }"
            ),
            "vec-push-through-ref-index": (
                "fn bad() -> &i32 { let x = 42; let mut v = Vec::new(); "
                "let r = &mut v; r.push(&x); v[0] }"
            ),
            "vec-insert-through-ref-return": (
                "fn bad() -> Vec<&i32> { let x = 42; let mut v = Vec::new(); "
                "let r = &mut v; r.insert(0, &x); v }"
            ),
            "hashmap-insert-through-ref-return": (
                "fn bad() -> HashMap<String, &i32> { let x = 42; let mut m = HashMap::new(); "
                "let r = &mut m; r.insert(String::from(\"k\"), &x); m }"
            ),
            "closure-return-local-ref": (
                "fn bad() -> &i32 { let x = 42; let f = |y: &i32| y; f(&x) }"
            ),
            "closure-alias-return-local-ref": (
                "fn bad() -> &i32 { let x = 42; let f = |y: &i32| y; let g = f; g(&x) }"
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
fn closure_ok(x: &i32) -> &i32 { let f = |y: &i32| y; f(x) }
fn closure_scalar_ok(x: &i32) -> i32 { let f = |y: &i32| *y; f(x) }
fn vec_push_ok(x: &i32) -> i32 { let mut v = Vec::new(); v.push(x); if v.len() == 1 { *x } else { 1 } }
fn vec_push_scalar_ok() -> i32 { let mut v = Vec::new(); v.push(42); v[0] }
fn vec_insert_ok(x: &i32) -> i32 { let mut v = Vec::new(); v.insert(0, x); if v.len() == 1 { *x } else { 1 } }
fn vec_insert_scalar_ok() -> i32 { let mut v = Vec::new(); v.insert(0, 42); v[0] }
// Compile-only controls: Vec::extend runtime panics independently on baseline.
fn vec_extend_scalar_control() -> i32 { let mut v = Vec::new(); v.extend([42]); v[0] }
fn vec_extend_borrowed_control(x: &i32) -> i32 { let mut v = Vec::new(); v.extend([x]); if v.len() == 1 { *x } else { 1 } }
struct RefHolder { p: &i32 }
fn ref_assign_ok(s: &mut RefHolder, x: &i32) -> &i32 { s.p = x; s.p }
fn ref_assign_local_ok(x: &i32) -> i32 { let mut s = RefHolder { p: &0 }; let r = &mut s; r.p = x; *s.p }
fn ref_array_assign_ok(a: &mut [&i32; 1], x: &i32) -> &i32 { a[0] = x; a[0] }
fn ref_array_local_ok(x: &i32) -> i32 { let mut a = [&0]; let r = &mut a; r[0] = x; if *a[0] == 42 { 42 } else { 1 } }
fn main() -> i32 {
    let x = 42;
    let (p, n) = pair_ok(&x);
    let q = match question_ok(&x) { Some(v) => *v, None => 0 };
    let vec = vec![&x];
    let mut rs = RefHolder { p: &0 };
    let mut ra = [&0];
    if *cast_ok(&x) + *unwrap_ok(&x) + *p + q + *vec_ok(&vec) + n + *closure_ok(&x) + closure_scalar_ok(&x) + vec_push_ok(&x) + vec_push_scalar_ok() + vec_insert_ok(&x) + vec_insert_scalar_ok() + *ref_assign_ok(&mut rs, &x) + ref_assign_local_ok(&x) + *ref_array_assign_ok(&mut ra, &x) + ref_array_local_ok(&x) == 631 {
        42
    } else { 1 }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)

    def test_mutating_ref_controls_work(self):
        source = """
fn push_borrowed_ok(v: &mut Vec<&i32>, x: &i32) -> i32 {
    v.push(x);
    if v.len() == 1 { *x } else { 1 }
}
fn push_local_ref_ok(x: &i32) -> i32 {
    let mut v = Vec::new();
    let r = &mut v;
    r.push(x);
    if r.len() == 1 { *x } else { 1 }
}
fn main() -> i32 {
    let x = 42;
    let mut v = Vec::new();
    if push_borrowed_ok(&mut v, &x) == 42 && push_local_ref_ok(&x) == 42 { 42 } else { 1 }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)

    def test_borrowed_container_borrows_work(self):
        source = """
fn str_ok(s: &String) -> &str { s.as_str() }
fn trim_ok(s: &String) -> &str { s.trim() }
fn get_ok(s: &str) -> Option<&str> { s.get(0..1) }
fn slice_ok(a: &[i32; 2]) -> &i32 { &a[0] }
fn array_slice_ok(a: &[i32; 2]) -> &[i32] { &a[..] }
fn vec_slice_ok(v: &Vec<i32>) -> &[i32] { &v[..] }
fn str_slice_ok(s: &String) -> &str { &s[..] }
// Compile-only controls: as_ref runtime behavior is independent.
fn str_as_ref_control(s: &String) -> &str { s.as_ref() }
fn box_as_ref_control(b: &Box<i32>) -> &i32 { b.as_ref() }
// Compile-only control: deref-of-borrowed-string runtime is independent.
fn deref_str_control(s: &String) -> &str { (*s).as_str() }
fn option_as_deref_ok(o: &Option<String>) -> Option<&str> { o.as_deref() }
fn main() -> i32 {
    let s = String::from("hi");
    let a = [40, 2];
    let v = vec![40, 2];
    let o = Some(String::from("hi"));
    let od_ok = match option_as_deref_ok(&o) { Some(p) => p.len() == 2, None => false };
    let part = get_ok(str_ok(&s));
    if *slice_ok(&a) == 40 && trim_ok(&s).len() == 2 && array_slice_ok(&a)[0] == 40 && vec_slice_ok(&v)[0] == 40 && str_slice_ok(&s).len() == 2 && od_ok {
        match part { Some(v) => if v.len() == 1 { 42 } else { 1 }, None => 1 }
    } else { 1 }
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            result, exe = self.compile(Path(tmp), source)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(subprocess.run([str(exe)], timeout=10).returncode, 42)


if __name__ == "__main__":
    unittest.main()
