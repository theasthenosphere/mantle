#!/usr/bin/env python3
"""Check dense inference with Python dyadic dot products and invalid values."""
import argparse
import math
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def source():
    rng = random.Random(87)
    checks = []
    for cols, rows in ((1, 3), (3, 2), (7, 5), (32, 4)):
        x = [rng.randrange(-16, 17) / 8 for _ in range(cols)]
        w = [rng.randrange(-16, 17) / 8 for _ in range(cols * rows)]
        b = [rng.randrange(-16, 17) / 8 for _ in range(rows)]
        expected = [b[r] + math.fsum(w[r*cols+c]*x[c] for c in range(cols)) for r in range(rows)]
        body = ["{", vec("x", [repr(v) for v in x]), vec("w", [repr(v) for v in w]),
                vec("b", [repr(v) for v in b]), "match native_inference::infer_dense(&x, &w, &b) {",
                "Some(out) => {", f"if out.len() != {rows} {{ return false; }}"]
        body.extend(f"if out[{i}] != {v!r} {{ return false; }}" for i, v in enumerate(expected))
        body += ["}, None => { return false; }, }", "}"]
        checks.append("\n".join(body))
    return "fn check() -> bool {\n" + "\n".join(checks) + """
let mut x: Vec<f64> = Vec::new(); let mut w: Vec<f64> = Vec::new();
let mut b: Vec<f64> = Vec::new(); let z: f64 = 0.0;
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
x.push(1.0); w.push(1.0); b.push(0.0);
x[0] = z / z;
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
x[0] = 1.0; w[0] = 1.0 / z;
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
w[0] = 1.0; b[0] = -1.0 / z;
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
b[0] = 0.0;
let mut huge: f64 = 1.5; let mut i: usize = 0;
while i < 1023 { huge = huge * 2.0; i = i + 1; }
x[0] = huge; w[0] = 2.0;
if native_inference::infer_dense(&x, &w, &b).is_some() ||
   native_inference::infer_mlp(&x, &w, &b, &w, &b).is_some() { return false; }
// A nonfinite weight times zero must still be rejected by the sum check.
x[0] = 0.0; w[0] = 1.0 / z;
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
w[0] = z / z;
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
// Both products are finite, but their sum overflows.
x[0] = 1.0; x.push(1.0); w[0] = huge; w.push(huge);
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
// An invalid value in a later row must reject the entire output.
w[0] = 1.0; w[1] = 1.0; w.push(1.0); w.push(1.0 / z); b.push(0.0);
if native_inference::infer_dense(&x, &w, &b).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-dense-finite-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Dense: four Python dot-product oracle cases and nonfinite rejection passed")


if __name__ == "__main__":
    main()
