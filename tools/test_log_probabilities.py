#!/usr/bin/env python3
"""Check shared candidate log probabilities against a Decimal oracle."""
import argparse
from decimal import Decimal, localcontext
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec
from test_silu_stability import literal


def source():
    rng = random.Random(382)
    cases = [([0.0], [0, 0]), ([3., 3., 3.], [2, 0, 2, 1]),
             ([1000., 999., -1000.], [2, 0, 1]),
             ([0., -40., -80.], [0, 1, 2]),
             ([0., -700., -745.], [0, 1, 2])]
    for n in (2, 3, 8, 31):
        for _ in range(4):
            cases.append(([rng.randrange(-80, 81) / 8 for _ in range(n)],
                          [rng.randrange(n) for _ in range(n + 3)]))
    checks = []
    with localcontext() as ctx:
        ctx.prec = 500
        for values, targets in cases:
            d = [Decimal.from_float(v) for v in values]
            peak = max(d)
            normalizer = sum((v - peak).exp() for v in d).ln()
            expected = [float(d[t] - peak - normalizer) for t in targets]
            body = ["{", vec("x", [literal(v) for v in values]),
                    vec("ids", [str(t) for t in targets], "usize"),
                    "match native_inference::infer_log_probabilities(&x, &ids) {",
                    f"Some(p) => {{ if p.len() != {len(targets)} {{ return false; }}"]
            for i, (target, value) in enumerate(zip(targets, expected)):
                body.append(f"match native_inference::infer_log_probability(&x, {target}) {{ "
                            f"Some(s) => {{ if p[{i}] != s {{ return false; }} }}, "
                            "None => { return false; }, }")
                if value == 0:
                    body.append(f"if p[{i}] != 0.0 {{ return false; }}")
                elif abs(value) < 2.2250738585072014e-308:
                    body.append(f"{{ let e: f64 = (p[{i}] - {literal(value)}) / pow2(-1074); "
                                "if e != e || e < -1.0 || e > 1.0 { return false; } }")
                else:
                    body.append(f"{{ let ratio: f64 = p[{i}] / {literal(value)}; "
                                "if ratio != ratio || ratio < 0.999999999999 || ratio > 1.000000000001 "
                                "{ return false; } }")
            body += ["}, None => { return false; }, }", "}"]
            checks.append("\n".join(body))
    return """
fn pow2(e: i32) -> f64 {
    let mut v: f64 = 1.0; let mut i: i32 = e;
    while i < 0 { v = v * 0.5; i = i + 1; }
    while i > 0 { v = v * 2.0; i = i - 1; }
    v
}
fn check() -> bool {
""" + "\n".join(checks) + """
let mut x: Vec<f64> = Vec::new();
let mut ids: Vec<usize> = Vec::new();
if native_inference::infer_log_probabilities(&x, &ids).is_some() { return false; }
x.push(1.0); ids.push(0);
ids.push(1);
if native_inference::infer_log_probabilities(&x, &ids).is_some() { return false; }
ids[1] = 0;
let zero: f64 = 0.0;
x.push(zero / zero);
if native_inference::infer_log_probabilities(&x, &ids).is_some() { return false; }
x[1] = 1.0 / zero;
if native_inference::infer_log_probabilities(&x, &ids).is_some() { return false; }
x[0] = -1.0 / zero; x[1] = 1.0;
if native_inference::infer_log_probabilities(&x, &ids).is_some() { return false; }
let mut huge: f64 = 1.0; let mut i: usize = 0;
while i < 1023 { huge = huge * 2.0; i = i + 1; }
x[0] = -1.5 * huge; x[1] = 1.5 * huge;
if native_inference::infer_log_probabilities(&x, &ids).is_some() { return false; }
ids = Vec::new(); i = 0;
while i < 131073 { ids.push(0); i = i + 1; }
if native_inference::infer_log_probabilities(&x, &ids).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compiler", type=Path, required=True)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-candidate-scores-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Candidate log probabilities: Decimal, scalar parity and invalid inputs passed")


if __name__ == "__main__":
    main()
