#!/usr/bin/env python3
"""Check compensated native dense sums against Python math.fsum."""
import argparse
import math
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def literal(value):
    if value == 0:
        return "0.0"
    mantissa, exponent = math.frexp(value)
    return f"({mantissa:.17f} * pow2({exponent}))"


def source():
    big = float(2 ** 54)
    cases = [([1., 1., 1.], [big, 1., -big, -big, 3., big], [0., 0.]),
             ([1., 1.], [1., -big], [big]),
             ([2., -4., 0.5], [1., 2., -4., -2., 0.5, 8.], [0.25, -1.])]
    checks = []
    for x, weights, bias in cases:
        expected = [math.fsum([b] + [weights[r * len(x) + c] * x[c] for c in range(len(x))])
                    for r, b in enumerate(bias)]
        body = ["{", vec("x", [literal(v) for v in x]),
                vec("w", [literal(v) for v in weights]), vec("b", [literal(v) for v in bias]),
                "match native_inference::infer_dense(&x, &w, &b) {",
                f"Some(out) => {{ if out.len() != {len(expected)} {{ return false; }}"]
        for i, value in enumerate(expected):
            body.append(f"if out[{i}] != {literal(value)} {{ return false; }}")
        body += ["}, None => { return false; }, }", "}"]
        checks.append("\n".join(body))
    return """
fn pow2(exponent: i32) -> f64 {
    let mut x: f64 = 1.0; let mut e: i32 = exponent;
    while e > 0 { x = x * 2.0; e = e - 1; }
    while e < 0 { x = x * 0.5; e = e + 1; }
    x
}
fn check() -> bool {
""" + "\n".join(checks) + """
let mut x: Vec<f64> = Vec::new(); x.push(pow2(1023));
let mut w: Vec<f64> = Vec::new(); w.push(2.0);
let mut b: Vec<f64> = Vec::new(); b.push(0.0);
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
let zero: f64 = 0.0; x[0] = 1.0; w[0] = zero / zero;
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
// Finite products can overflow the running sum before later terms.
x[0] = pow2(1023); x.push(pow2(1023)); w[0] = 1.0; w.push(1.0);
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
x[1] = -x[0]; w[1] = -1.0;
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
// Negative running-sum overflow and independent product overflow.
x[0] = -pow2(1023); x[1] = -pow2(1023); w[0] = 1.0; w[1] = 1.0;
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
x[0] = pow2(1023); x[1] = 0.0; w[0] = 2.0;
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
x[0] = 1.0; x[1] = 1.0; w[0] = 1.0; w[1] = 1.0; b[0] = 1.0 / zero;
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-dense-accumulation-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Dense: fsum cancellation oracle and overflow rejection passed")


if __name__ == "__main__":
    main()
