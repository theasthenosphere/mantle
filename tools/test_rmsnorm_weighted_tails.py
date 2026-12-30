#!/usr/bin/env python3
"""Check weighted RMSNorm tails against a high-precision Decimal reference."""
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
    shift = exponent - 53
    outer = max(-1022, min(1023, shift))
    return f"((({numerator}i64 as f64) * pow2({shift - outer})) * pow2({outer}))"


def reference(values, weights, epsilon):
    with localcontext() as ctx:
        ctx.prec = 1800
        xs = [Decimal.from_float(v) for v in values]
        ws = [Decimal.from_float(w) for w in weights]
        rms = (sum(x * x for x in xs) / len(xs) + Decimal.from_float(epsilon)).sqrt()
        return [float(w * x / rms) for x, w in zip(xs, ws)]


def source():
    big = math.ldexp(1.0, 1000)
    small = math.ldexp(1.0, -1000)
    tiny = math.ldexp(1.0, -1074)
    cases = [
        ([1e308, 1e-16], [1.0, 2.0], 1.0),
        ([1e308, -1e-16], [1.0, -3.0], 1.0),
        ([1e308, 1e-12], [1.0, 2.0], 1.0),
        ([1e308, 1e-16], [1.0, 0.25], 1.0),
        ([big, small, -small], [1.0, big, -big], small),
        ([big, math.ldexp(1.0, -70)], [1.0, big], small),
        ([big, tiny], [1.0, big], small),
        ([small, tiny], [1.0, big], tiny),
        ([0.25, tiny], [1.0, math.ldexp(1.0, 1023)], 1e-5),
        ([1.0, -2.0, 0.0], [2.0, -0.5, 1.0], 1e-5),
    ]
    checks = []
    for values, weights, eps in cases:
        expected = reference(values, weights, eps)
        body = ["{", vec("x", [literal(v) for v in values]),
                vec("w", ["99.0"] + [literal(w) for w in weights]),
                f"match native_inference::infer_rmsnorm(&x, &w, 1, {literal(eps)}) {{",
                f"Some(out) => {{ if out.len() != {len(values)} {{ return false; }}"]
        for i, value in enumerate(expected):
            if value == 0:
                body.append(f"if out[{i}] != 0.0 {{ return false; }}")
            else:
                body.append(f"let ratio_{i}: f64 = out[{i}] / {literal(value)}; "
                            f"if ratio_{i} != ratio_{i} || ratio_{i} < 0.999999999999 || "
                            f"ratio_{i} > 1.000000000001 {{ return false; }}")
        body += ["}, None => { return false; }, }", "}"]
        checks.append(f"fn check_{len(checks)}() -> bool {{\n" + "\n".join(body) + "\ntrue\n}")
    # Small squared entries disappear in a sequential sum after the first
    # unit term. Compute the repeated-row reference without a large oracle list.
    count = 65536
    small = 1e-8
    eps = 1e-5
    with localcontext() as ctx:
        ctx.prec = 100
        d = Decimal.from_float(small)
        rms = ((1 + count * d * d) / (count + 1) + Decimal.from_float(eps)).sqrt()
        expected = float(1 / rms)
    checks.append(f"""fn check_long_row() -> bool {{
let mut x: Vec<f64> = Vec::new(); let mut w: Vec<f64> = Vec::new();
x.push(1.0); w.push(1.0); let mut i: usize = 0;
while i < {count} {{ x.push({literal(small)}); w.push(1.0); i = i + 1; }}
match native_inference::infer_rmsnorm(&x, &w, 0, {literal(eps)}) {{
    Some(out) => {{ let ratio: f64 = out[0] / {literal(expected)};
        if out.len() != {count + 1} || ratio != ratio || ratio < 0.999999999999999 || ratio > 1.000000000000001 {{ return false; }} }},
    None => {{ return false; }},
}}
true
}}
""")
    return """
fn pow2(exponent: i32) -> f64 {
    let mut x: f64 = 1.0; let mut e: i32 = exponent;
    while e > 0 { x = x * 2.0; e = e - 1; }
    while e < 0 { x = x * 0.5; e = e + 1; }
    x
}
""" + "\n".join(checks) + "\nfn main() -> i32 {\n" + "\n".join(
        f"if !check_{i}() {{ return {i + 1}; }}" for i in range(len(checks) - 1)
    ) + "\nif !check_long_row() { return 99; }\n0\n}\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-rms-tails-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("RMSNorm: weighted tails and long-row Decimal oracle cases passed")


if __name__ == "__main__":
    main()
