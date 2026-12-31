#!/usr/bin/env python3
"""Check native Mantle top-k selection against Python's stable ordering."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def source():
    rng = random.Random(714)
    cases = [([0.0, -0.0, 3.0, 3.0, -1.0], k) for k in range(1, 6)]
    cases += [([float(rng.randrange(-12, 13)) for _ in range(37)], k)
              for k in (1, 2, 7, 36, 37)]
    # Repeated cutoff ties exercise rejected candidates after the cache is full.
    cases += [([float((i * 13) % 9 - 4) for i in range(73)], k)
              for k in (1, 3, 8, 32)]
    cases += [([float(i) for i in range(40)], 7),
              ([float(40 - i) for i in range(40)], 7)]
    checks = []
    for values, k in cases:
        literals = [repr(v) for v in values]
        expected = sorted(range(len(values)), key=lambda i: -values[i])[:k]
        checks.append("{\n" + vec("x", literals) + f"""
match native_inference::infer_top_k(&x, {k}) {{
    Some(ids) => {{
        if ids.len() != {k} {{ return false; }}
""" + "\n".join(f"        if ids[{i}] != {v} {{ return false; }}"
                    for i, v in enumerate(expected)) + "\n    },\n    None => { return false; },\n}\n" +
                      "\n".join(f"if x[{i}] != {v} {{ return false; }}"
                                for i, v in enumerate(literals)) + "\n}")
    return "fn check() -> bool {\n" + "\n".join(checks) + """
let mut x: Vec<f64> = Vec::new();
if native_inference::infer_top_k(&x, 1).is_some() { return false; }
x.push(1.0);
if native_inference::infer_top_k(&x, 0).is_some() ||
   native_inference::infer_top_k(&x, 2).is_some() ||
   native_inference::infer_top_k(&x, 257).is_some() { return false; }
// A nonfinite score must reject the whole input, including a trailing score.
let z: f64 = x[0] - x[0];
x.push(1.0 / z);
if native_inference::infer_top_k(&x, 1).is_some() { return false; }
let mut nan: Vec<f64> = Vec::new();
nan.push(1.0); nan.push(z / z);
if native_inference::infer_top_k(&nan, 1).is_some() { return false; }
let mut neg_inf: Vec<f64> = Vec::new();
neg_inf.push(-1.0 / z);
if native_inference::infer_top_k(&neg_inf, 1).is_some() { return false; }
let mut many: Vec<f64> = Vec::new();
let mut i: usize = 0;
while i < 257 { many.push(0.0); i = i + 1; }
match native_inference::infer_top_k(&many, 256) {
    Some(ids) => { if ids.len() != 256 || ids[0] != 0 || ids[255] != 255 { return false; } },
    None => { return false; },
}
if native_inference::infer_top_k(&many, 257).is_some() { return false; }
while i < 65537 { many.push(0.0); i = i + 1; }
if native_inference::infer_top_k(&many, 1).is_some() { return false; }
// Single selection must agree with argmax at finite extremes and ties.
let mut huge: f64 = 1.0;
let mut power: usize = 0;
while power < 1023 { huge = huge * 2.0; power = power + 1; }
let mut extreme: Vec<f64> = Vec::new();
extreme.push(-huge); extreme.push(-0.0); extreme.push(0.0);
extreme.push(huge); extreme.push(huge);
match native_inference::infer_top_k(&extreme, 1) {
    Some(ids) => { if ids.len() != 1 || ids[0] != 3 { return false; } },
    None => { return false; },
}
extreme[3] = -huge; extreme[4] = -huge;
match native_inference::infer_top_k(&extreme, 1) {
    Some(ids) => { if ids.len() != 1 || ids[0] != 1 { return false; } },
    None => { return false; },
}
// Independently rank each selected ID by counting all higher scores and
// earlier equal scores. Exercise both sides of the insertion threshold.
let mut pattern: usize = 0;
while pattern < 3 {
    let mut values: Vec<f64> = Vec::new();
    let mut j: usize = 0;
    while j < 257 {
        let mut v: f64 = j as f64;
        if pattern == 1 { v = 257.0 - j as f64; }
        if pattern == 2 { v = ((j * 13) % 17) as f64; }
        values.push(v);
        j = j + 1;
    }
    let mut k: usize = 15;
    while k <= 256 {
        match native_inference::infer_top_k(&values, k) {
            Some(ids) => {
                if ids.len() != k { return false; }
                let mut r: usize = 0;
                while r < k {
                    let id: usize = ids[r];
                    if id >= values.len() { return false; }
                    let mut rank: usize = 0;
                    let mut t: usize = 0;
                    while t < values.len() {
                        if values[t] > values[id] || (values[t] == values[id] && t < id) {
                            rank = rank + 1;
                        }
                        t = t + 1;
                    }
                    if rank != r { return false; }
                    r = r + 1;
                }
            },
            None => { return false; },
        }
        if k == 15 { k = 16; } else { k = k * 2; }
    }
    pattern = pattern + 1;
}
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-topk-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)],
                       check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Top-k: ordering, input preservation, boundaries and nonfinite rejection passed")


if __name__ == "__main__":
    main()
