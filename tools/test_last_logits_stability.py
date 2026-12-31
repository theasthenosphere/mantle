#!/usr/bin/env python3
"""Check final-row logits against Python fsum and invalid inputs."""
import argparse
import math
from pathlib import Path
import random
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
    rng = random.Random(301)
    big = float(2 ** 54)
    cases = [([1., 1., 1.], [big, 1., -big, -big, 3., big])]
    for dim, vocab in [(2, 4), (7, 3), (16, 5)]:
        cases.append(([rng.randrange(-16, 17) / 8 for _ in range(dim)],
                      [rng.randrange(-16, 17) / 8 for _ in range(dim * vocab)]))
    # Powers-of-two inputs keep products exact while exercising mixed
    # magnitudes and cancellation against an independent fsum oracle.
    for dim, vocab in [(1, 7), (3, 6), (5, 4), (9, 3), (11, 2)]:
        last = [math.ldexp(rng.choice((-3, -1, 0, 1, 3)), rng.randrange(-8, 9))
                for _ in range(dim)]
        head = [math.ldexp(rng.choice((-3, -1, 0, 1, 3)), rng.randrange(-8, 9))
                for _ in range(dim * vocab)]
        cases.append((last, head))
    checks = []
    for case_index, (last, head) in enumerate(cases):
        dim = len(last)
        expected = [math.fsum(last[c] * head[r * dim + c] for c in range(dim))
                    for r in range(len(head) // dim)]
        body = ["{", vec("h", [literal(v) for v in [9.] * dim + last]),
                vec("w", [literal(v) for v in head]),
                f"match native_inference::infer_last_logits(&h, &w, {dim}) {{",
                f"Some(out) => {{ if out.len() != {len(expected)} {{ return false; }}"]
        for i, value in enumerate(expected):
            if case_index < 4:
                body.append(f"if out[{i}] != {literal(value)} {{ return false; }}")
            else:
                # Decimal literal parsing can round the expected value by
                # one ulp. Bound the comparison tightly around the oracle.
                tolerance = max(abs(value) * 2e-15, 1e-15)
                body.append(f"if out[{i}] < {literal(value - tolerance)} || out[{i}] > {literal(value + tolerance)} {{ return false; }}")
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
let zero: f64 = 0.0;
let mut h: Vec<f64> = Vec::new(); h.push(zero / zero); h.push(1.0);
let mut w: Vec<f64> = Vec::new(); w.push(2.0);
// Earlier rows do not participate in the projection.
match native_inference::infer_last_logits(&h, &w, 1) {
    Some(out) => { if out.len() != 1 || out[0] != 2.0 { return false; } },
    None => { return false; },
}
if native_inference::infer_last_logits(&h, &w, 0).is_some() ||
   native_inference::infer_last_logits(&h, &w, 3).is_some() { return false; }
h[1] = zero / zero;
if native_inference::infer_last_logits(&h, &w, 1).is_some() { return false; }
h[1] = 1.0; w[0] = 1.0 / zero;
if native_inference::infer_last_logits(&h, &w, 1).is_some() { return false; }
h[1] = pow2(1023); w[0] = 2.0;
if native_inference::infer_last_logits(&h, &w, 1).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-last-logits-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Final logits: fsum oracle, row selection and invalid inputs passed")


if __name__ == "__main__":
    main()
