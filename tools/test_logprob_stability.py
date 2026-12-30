#!/usr/bin/env python3
"""Check native log probabilities against a high precision Decimal oracle."""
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


def oracle(values, target):
    with localcontext() as ctx:
        ctx.prec = 500
        d = [Decimal.from_float(v) for v in values]
        peak = max(d)
        return float(d[target] - peak - sum((v - peak).exp() for v in d).ln())


def check(values, target):
    expected = oracle(values, target)
    if expected == 0:
        comparison = "if p != 0.0 { return false; }"
    elif abs(expected) < math.ldexp(1., -1022):
        comparison = (f"let err: f64 = (p - {literal(expected)}) / pow2(-1074); "
                      "if err != err || err < -1.0 || err > 1.0 || p == 0.0 { return false; }")
    else:
        comparison = (f"let ratio: f64 = p / {literal(expected)}; "
                      "if ratio != ratio || ratio < 0.9999999999995 || ratio > 1.0000000000005 { return false; }")
    return ("{\n" + vec("x", [literal(v) for v in values]) +
            f"\nmatch native_inference::infer_log_probability(&x, {target}) {{ "
            f"Some(p) => {{ {comparison} }}, None => {{ return false; }}, }}\n}}")


def source():
    cases = [([0., -x], 0) for x in (0., 1., 20., 36., 37., 40., 50., 79., 80., 81., 100., 300., 699.9999, 700., 700.0001, 740., 744., 745., 746., 1000.)]
    cases += [([-x, 0., 0.], 1) for x in (0., 1., 40., 100., 700.)]
    cases += [([1000., 960., 950.], 0), ([-1000., -1040., -1050.], 0),
              ([0., -40., -40., -40.], 0), ([0., -100.], 1), ([2., 2., 2.], 2)]
    rng = random.Random(117)
    cases += [([rng.randrange(-200, 201) / 8 for _ in range(17)], i % 17) for i in range(16)]
    checks = "\n".join(check(v, t) for v, t in cases)
    # A zero attention/FFN decoder with a dominant classifier output.
    norm = 1 / math.sqrt(0.5 + 1e-5)
    sections = [[1., 0., 0., 0.], [1., 1.], [0.] * 4, [0.] * 4, [0.] * 4,
                [0.] * 4, [1., 1.], [0.] * 4, [0.] * 4, [0.] * 4, [1., 1.],
                [0., 0., -40. / norm, 0.]]
    weights = [v for section in sections for v in section]
    expected = oracle([0., -40.], 0)
    decoder = "\n".join(["{", vec("cfg", ["2", "2", "1", "1", "1", "2", "1", "0"], "usize"),
                          vec("weights", [literal(v) for v in weights]),
                          vec("ids", ["0", "0"], "usize"),
                          "match native_inference::infer_llama2_score_tokens(&ids, &cfg, &weights) {",
                          f"Some(s) => {{ let ratio: f64 = s[0] / {literal(expected)}; "
                          "if s.len() != 1 || ratio != ratio || ratio < 0.9999999999995 || ratio > 1.0000000000005 { return false; } },",
                          "None => { return false; }, }", "}"])
    many_expected = oracle([0.] + [-750.] * 4096, 0)
    many = ("{ let mut x: Vec<f64> = Vec::new(); x.push(0.0); let mut i: usize = 0; "
            "while i < 4096 { x.push(-750.0); i = i + 1; } "
            "match native_inference::infer_log_probability(&x, 0) { "
            f"Some(p) => {{ let err: f64 = (p - {literal(many_expected)}) / pow2(-1074); "
            "if p == 0.0 || err != err || err < -1.0 || err > 1.0 { return false; } }, "
            "None => { return false; }, } }")
    extreme = ("{ let mut x: Vec<f64> = Vec::new(); let huge: f64 = pow2(1023) * 1.5; "
               "x.push(huge); x.push(-huge); "
               "match native_inference::infer_log_probability(&x, 0) { "
               "Some(p) => { if p != 0.0 { return false; } }, None => { return false; }, } "
               "if native_inference::infer_log_probability(&x, 1).is_some() { return false; } }")
    return """
fn pow2(exponent: i32) -> f64 {
    let mut x: f64 = 1.0; let mut e: i32 = exponent;
    while e > 0 { x = x * 2.0; e = e - 1; }
    while e < 0 { x = x * 0.5; e = e + 1; }
    x
}
fn check() -> bool {
""" + checks + "\n" + many + "\n" + extreme + "\n" + decoder + "\ntrue }\nfn main() -> i32 { if check() { 0 } else { 1 } }\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-logprob-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Log probability: Decimal oracle and dominant decoder score passed")


if __name__ == "__main__":
    main()
