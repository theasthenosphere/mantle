#!/usr/bin/env python3
"""Compare scaled native RMS normalization with Python's hypot reference."""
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
    return f"({mantissa:.16f} * pow2({exponent}))"


def source():
    big, small = math.ldexp(1.0, 1000), math.ldexp(1.0, -1000)
    cases = [([1.0, -2.0, 3.0], [0.5, 1.0, -2.0], 1e-5),
             ([big, -big, big / 2], [1.0, -0.5, 2.0], small),
             ([small, -small, small / 2], [1.0, 2.0, -1.0], small),
             ([big, small, 0.0], [0.5, 1.0, 1.0], big),
             ([0.0, 0.0], [1.0, -2.0], small)]
    checks = []
    for x, weights, eps in cases:
        denom = math.hypot(*(v / math.sqrt(len(x)) for v in x), math.sqrt(eps))
        expected = [w * (v / denom) for v, w in zip(x, weights)]
        body = ["{", vec("x", [literal(v) for v in x]),
                vec("w", ["99.0"] + [literal(v) for v in weights] + ["99.0"]),
                f"match native_inference::infer_rmsnorm(&x, &w, 1, {literal(eps)}) {{",
                "Some(out) => {", f"if out.len() != {len(x)} {{ return false; }}"]
        for i, value in enumerate(expected):
            if value == 0:
                body.append(f"if out[{i}] != 0.0 {{ return false; }}")
            else:
                body.append(f"let ratio_{i}: f64 = out[{i}] / {literal(value)}; "
                            f"if ratio_{i} != ratio_{i} || ratio_{i} < 0.999999999999 || ratio_{i} > 1.000000000001 {{ return false; }}")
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
let mut x: Vec<f64> = Vec::new(); x.push(1.0);
let mut w: Vec<f64> = Vec::new(); w.push(1.0);
let max: u64 = 18446744073709551615u64;
let zero: f64 = 0.0;
if native_inference::infer_rmsnorm(&x, &w, max as usize, 0.1).is_some() ||
   native_inference::infer_rmsnorm(&x, &w, 0, 0.0).is_some() ||
   native_inference::infer_rmsnorm(&x, &w, 0, zero / zero).is_some() ||
   native_inference::infer_rmsnorm(&x, &w, 0, 1.0 / zero).is_some() { return false; }
x[0] = 1.0 / zero;
if native_inference::infer_rmsnorm(&x, &w, 0, 0.1).is_some() { return false; }
x[0] = 1.0; w[0] = zero / zero;
if native_inference::infer_rmsnorm(&x, &w, 0, 0.1).is_some() { return false; }
// Nonfinite weights must reject even when multiplied by zero or a tiny
// scaled input, and on the extreme-scale division path.
x[0] = 0.0; w[0] = 1.0 / zero;
if native_inference::infer_rmsnorm(&x, &w, 0, 0.1).is_some() { return false; }
x[0] = pow2(-1000); w[0] = -1.0 / zero;
if native_inference::infer_rmsnorm(&x, &w, 0, pow2(-1000)).is_some() { return false; }
let mut four: Vec<f64> = Vec::new(); four.push(1.0); four.push(0.0); four.push(0.0); four.push(0.0);
let mut huge_w: Vec<f64> = Vec::new(); huge_w.push(pow2(1023) * 1.5); huge_w.push(1.0); huge_w.push(1.0); huge_w.push(1.0);
if native_inference::infer_rmsnorm(&four, &huge_w, 0, 0.00001).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-rms-stability-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("RMSNorm: five hypot oracle cases and invalid input checks passed")


if __name__ == "__main__":
    main()
