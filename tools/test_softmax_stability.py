#!/usr/bin/env python3
"""Compare finite native softmax with Python and reject nonfinite logits."""
import argparse
import math
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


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
    return "fn check() -> bool {\n" + "\n".join(checks) + """
let mut x: Vec<f64> = Vec::new();
if native_inference::infer_softmax(&x).is_some() { return false; }
let zero: f64 = 0.0;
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
    print("Softmax: nine Python oracle cases, finite extremes and nonfinite rejection passed")


if __name__ == "__main__":
    main()
