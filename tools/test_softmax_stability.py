#!/usr/bin/env python3
"""Compare finite native softmax with Python and reject nonfinite logits."""
import argparse
from decimal import Decimal, localcontext
import math
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec
from test_silu_stability import literal


def precise_checks():
    cases = [[-1000., -1001., -999.], [-1040., -1000., -1050.],
             [1., math.nextafter(1., 2.), 1.],
             [-1., math.nextafter(-1., -2.), -1.],
             [-3., -3., -2., -3., -1.], [-1., -2., -3., -1.],
             [0., -40., -80., -81., -100., -300., -700., -700.01, -740., -745., -746.],
             [0., 0., -1.], [1000., 999., -1000.],
             [0., -745.1, -745.13, -745.2, -745.5, -745.9, -746.], [0., 0., -744.5],
             [125., -574.999, -575., -575.001, -600., -620., -621., -622.]]
    checks = []
    with localcontext() as ctx:
        ctx.prec = 500
        for values in cases:
            d = [Decimal.from_float(v) for v in values]
            peak = max(d)
            exps = [(v - peak).exp() for v in d]
            total = sum(exps)
            expected = [float(v / total) for v in exps]
            body = ["{", vec("x", [literal(v) for v in values]),
                    "match native_inference::infer_softmax(&x) {",
                    "Some(p) => {", f"if p.len() != {len(values)} {{ return false; }}"]
            for i, v in enumerate(expected):
                if v == 0:
                    body.append(f"if p[{i}] != 0.0 {{ return false; }}")
                elif v < math.ldexp(1., -1022):
                    body.append(f"{{ let err: f64 = (p[{i}] - {literal(v)}) / pow2(-1074); "
                                f"if err != err || err < -1.0 || err > 1.0 || p[{i}] == 0.0 {{ return false; }} }}")
                else:
                    body.append(f"{{ let ratio: f64 = p[{i}] / {literal(v)}; "
                                "if ratio != ratio || ratio < 0.9999999999995 || ratio > 1.0000000000005 { return false; } }")
            body += ["}, None => { return false; }, }", "}"]
            checks.append("\n".join(body))
        dominant = float(1 / (1 + 4096 * Decimal(-40).exp()))
    checks.append("{ let mut x: Vec<f64> = Vec::new(); x.push(0.0); let mut i: usize = 0; "
                  "while i < 4096 { x.push(-40.0); i = i + 1; } "
                  "match native_inference::infer_softmax(&x) { Some(p) => { "
                  f"let err: f64 = p[0] - {literal(dominant)}; "
                  "if err < -0.0000000000000002221 || err > 0.0000000000000002221 { return false; } "
                  "}, None => { return false; }, } }")
    # A cached value contributes only through a score of approximately -100.
    # The second output coordinate exposes the attention probability.
    norm = 1 / math.sqrt(0.5 + 1e-5)
    key = [-100 * math.sqrt(2) * math.cos(1) / norm,
           -100 * math.sqrt(2) * math.sin(1) / norm]
    sections = [[1., 0., 0., 0.], [1., 1.], [1., 0., 0., 1.],
                [0.] * 4, [0.] * 4, [1., 0., 0., 1.], [1., 1.],
                [0.] * 4, [0.] * 4, [0.] * 4, [1., 1.], [1., 0., 0., 1.]]
    weights = [v for section in sections for v in section]
    att = math.exp(-100) / (1 + math.exp(-100))
    expected = att / math.sqrt((1 + att * att) / 2 + 1e-5)
    checks.append("\n".join(["{", vec("cfg", ["2", "2", "1", "1", "1", "2", "2", "0"], "usize"),
        vec("weights", [literal(v) for v in weights]),
        vec("k", [literal(v) for v in key] + ["0.0", "0.0"]),
        vec("v", ["0.0", "1.0", "0.0", "0.0"]),
        "match native_inference::infer_llama2_forward(0, 1, &cfg, &weights, &mut k, &mut v) {",
        f"Some(out) => {{ let ratio: f64 = out[1] / {literal(expected)}; "
        "if ratio != ratio || ratio < 0.999999999999 || ratio > 1.000000000001 { return false; } },",
        "None => { return false; }, }", "}"]))
    return "\n".join(checks)


def source():
    rng = random.Random(913)
    cases = [[0.0], [3.0, 3.0, 3.0], [1000.0, 999.0, -1000.0],
             [-1000.0, -1001.0, -999.0], [80.0, 0.0, -80.0]]
    cases += [[rng.randrange(-800, 801) / 8 for _ in range(n)] for n in (2, 7, 32, 64)]
    checks = []
    for values in cases:
        peak = max(values)
        exps = [math.exp(v - peak) for v in values]
        expected = [v / sum(exps) for v in exps]
        body = ["{", vec("x", [repr(v) for v in values]),
                "match native_inference::infer_softmax(&x) {",
                "Some(p) => {", f"if p.len() != {len(values)} {{ return false; }}"]
        for i, v in enumerate(expected):
            body.append(f"if p[{i}] != p[{i}] || p[{i}] < {v-1e-10:.12f} || p[{i}] > {v+1e-10:.12f} {{ return false; }}")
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
""" + "\n".join(checks) + "\n" + precise_checks() + """
let mut x: Vec<f64> = Vec::new();
if native_inference::infer_softmax(&x).is_some() { return false; }
let zero: f64 = 0.0;
x.push(zero / zero);
if native_inference::infer_softmax(&x).is_some() { return false; }
x[0] = 1.0 / zero;
if native_inference::infer_softmax(&x).is_some() { return false; }
x[0] = -1.0 / zero;
if native_inference::infer_softmax(&x).is_some() { return false; }
x[0] = -0.0;
match native_inference::infer_softmax(&x) {
    Some(p) => { if p.len() != 1 || p[0] != 1.0 { return false; } },
    None => { return false; },
}
x = Vec::new();
x.push(-0.0); x.push(0.0); x.push(-0.0);
match native_inference::infer_softmax(&x) {
    Some(p) => {
        if p.len() != 3 || p[0] != 1.0 / 3.0 || p[1] != p[0] || p[2] != p[0] { return false; }
    },
    None => { return false; },
}
x = Vec::new();
let mut equal_i: usize = 0;
while equal_i < 4096 { x.push(7.0); equal_i = equal_i + 1; }
match native_inference::infer_softmax(&x) {
    Some(p) => {
        if p.len() != 4096 { return false; }
        equal_i = 0;
        while equal_i < p.len() { if p[equal_i] != 1.0 / 4096.0 { return false; } equal_i = equal_i + 1; }
    },
    None => { return false; },
}
x = Vec::new();
x.push(zero / zero); x.push(1.0);
if native_inference::infer_softmax(&x).is_some() { return false; }
x[0] = 1.0; x[1] = 1.0 / zero;
if native_inference::infer_softmax(&x).is_some() { return false; }
x[1] = -1.0 / zero;
if native_inference::infer_softmax(&x).is_some() { return false; }
// The difference overflows, but the finite-input softmax is still defined.
let mut huge: f64 = 1.0; let mut i: usize = 0;
while i < 1023 { huge = huge * 2.0; i = i + 1; }
x[0] = -huge * 1.5; x[1] = huge * 1.5;
match native_inference::infer_softmax(&x) {
    Some(p) => { if p.len() != 2 || p[0] != 0.0 || p[1] != 1.0 { return false; } },
    None => { return false; },
}
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-softmax-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Softmax: Python and Decimal oracles, decoder attention and finite extremes passed")


if __name__ == "__main__":
    main()
