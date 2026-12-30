#!/usr/bin/env python3
"""Compare layer normalization with a high-precision decimal reference."""
import argparse
from decimal import Decimal, localcontext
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
    numerator = int(mantissa * (1 << 53))
    return f"(({numerator}i64 as f64) * pow2({exponent - 53}))"


def reference(values, epsilon):
    with localcontext() as ctx:
        ctx.prec = 1000
        xs = [Decimal.from_float(v) for v in values]
        n = Decimal(len(xs))
        mean = sum(xs) / n
        variance = sum((v - mean)**2 for v in xs) / n
        scale = (variance + Decimal.from_float(epsilon)).sqrt()
        return [float((v - mean) / scale) for v in xs]


def source():
    big, small, step = math.ldexp(1.0, 1000), math.ldexp(1.0, -1000), math.ldexp(1.0, 950)
    extreme = math.ldexp(1.5, 1023)
    cases = [([1.0, 2.0, -3.0, 7.0], 1e-5), ([big, -big, big / 2], small),
             ([small, -small, small / 2], small), ([big, big, big], small),
             ([big, big + step, big - step], small), ([0.0, 0.0], 0.1),
             ([3.0, 3.0, 3.0, 3.0], 1e-5), ([extreme, -extreme, 0.0], small)]
    checks = []
    for values, eps in cases:
        expected = reference(values, eps)
        body = ["{", vec("x", [literal(v) for v in values]),
                f"match native_inference::infer_layer_norm(&x, {literal(eps)}) {{",
                "Some(out) => {", f"if out.len() != {len(values)} {{ return false; }}"]
        for i, value in enumerate(expected):
            body.append(f"let d{i}: f64 = out[{i}] - {value:.12f}; "
                        f"if d{i} != d{i} || d{i} < -1e-10 || d{i} > 1e-10 {{ return false; }}")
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
let mut x: Vec<f64> = Vec::new();
if native_inference::infer_layer_norm(&x, 0.1).is_some() { return false; }
x.push(1.0); let z: f64 = 0.0;
if native_inference::infer_layer_norm(&x, 0.0).is_some() ||
   native_inference::infer_layer_norm(&x, z / z).is_some() ||
   native_inference::infer_layer_norm(&x, 1.0 / z).is_some() { return false; }
x.push(z / z);
if native_inference::infer_layer_norm(&x, 0.1).is_some() { return false; }
x[1] = -1.0 / z;
if native_inference::infer_layer_norm(&x, 0.1).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-layer-norm-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Layer norm: eight decimal oracle cases and invalid input checks passed")


if __name__ == "__main__":
    main()
