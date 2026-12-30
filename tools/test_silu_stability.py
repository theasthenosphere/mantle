#!/usr/bin/env python3
"""Check native SiLU against a high-precision Decimal oracle."""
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
    if exponent < -1021:
        units = round(abs(value) / math.ulp(0.0))
        sign = "-" if value < 0 else ""
        return f"({sign}({units} as f64) * pow2(-1074))"
    return f"({mantissa:.17f} * pow2({exponent}))"


def source():
    checks = []
    with localcontext() as ctx:
        ctx.prec = 100
        for x in [-1000., -760., -752., -751., -750., -745., -740., -710., -700.,
                  -300., -100., -80., -40.0001, -40., -1., 0., 1., 40., 700., 1000.,
                  -715.8125, -700.0001, -699.9999, -40.0000000001, -39.9999999999] + [
                      -700.0 - i / 4 for i in range(1, 222)
                  ] + [-708.0 - i / 8 for i in range(353)]:
            d = Decimal.from_float(x)
            expected = float(d / (1 + (-d).exp()))
            if expected == 0:
                check = "if y != 0.0 { return false; }"
                if x < 0:
                    check += " if 1.0 / y >= 0.0 { return false; }"
            elif abs(expected) < math.ldexp(1., -1022):
                # Permit one subnormal ULP, but never lose a nonzero tail.
                check = (f"if y == 0.0 {{ return false; }} let err: f64 = (y - {literal(expected)}) / pow2(-1074); "
                         "if err != err || err < -1.0 || err > 1.0 { return false; }")
            else:
                check = (f"let ratio: f64 = y / {literal(expected)}; "
                         "if ratio != ratio || ratio < 0.999999999995 || ratio > 1.000000000005 { return false; }")
            checks.append(f"{{ let y: f64 = native_inference::infer_silu({literal(x)}); {check} }}")
    # A tiny decoder exposes the negative SwiGLU tail in the second residual
    # coordinate, which the classifier projects directly into its first logit.
    norm = 1 / math.sqrt(0.5 + 1e-5)
    gate = -100 * norm
    tail = gate * math.exp(gate) * norm
    expected = tail / math.sqrt((1 + tail * tail) / 2 + 1e-5)
    weights = ([1., 0., 0., 1.] + [1., 1.] + [0.] * 16 + [1., 1.] +
               [-100., 0., 0., 0.] + [0., 0., 1., 0.] + [1., 0., 0., 0.] +
               [1., 1.] + [0., 1., 0., 0.])
    decoder = "\n".join([
        "{", vec("cfg", ["2", "2", "1", "1", "1", "2", "1", "0"], "usize"),
        vec("weights", [repr(v) for v in weights]),
        "let mut k: Vec<f64> = Vec::new(); k.push(0.0); k.push(0.0);",
        "let mut v: Vec<f64> = Vec::new(); v.push(0.0); v.push(0.0);",
        "let out = match native_inference::infer_llama2_forward(0, 0, &cfg, &weights, &mut k, &mut v) { Some(x) => x, None => { return false; }, };",
        f"let ratio: f64 = out[0] / {literal(expected)};",
        "if ratio != ratio || ratio < 0.999999999995 || ratio > 1.000000000005 || out[1] != 0.0 { return false; }", "}"])
    return """
fn pow2(exponent: i32) -> f64 {
    let mut x: f64 = 1.0; let mut e: i32 = exponent;
    while e > 0 { x = x * 2.0; e = e - 1; }
    while e < 0 { x = x * 0.5; e = e + 1; }
    x
}
fn check() -> bool {
""" + "\n".join(checks) + "\n" + decoder + """
let zero: f64 = 0.0;
let neg: f64 = native_inference::infer_silu(-1.0 / zero);
if neg != 0.0 || 1.0 / neg >= 0.0 { return false; }
let pos: f64 = native_inference::infer_silu(1.0 / zero);
if pos <= pow2(1023) { return false; }
let nan: f64 = native_inference::infer_silu(zero / zero);
if nan - nan == 0.0 { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-silu-stability-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("SiLU: Decimal oracle, subnormal tails and infinity checks passed")


if __name__ == "__main__":
    main()
