#!/usr/bin/env python3
"""Check UBELQ8 dense output against scalar binary64 terms and math.fsum."""
import argparse
import math
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec
from test_silu_stability import literal


def source():
    rng = random.Random(1901)
    cases = []
    for rows, cols, divisor in ((1, 1, 1), (7, 33, 3), (11, 128, 127), (4, 257, 65537),
                                 (3, 19, 2147483648), (5, 41, 4294967295)):
        x = [rng.randrange(-100, 101) / 16 for _ in range(cols)]
        bias = [rng.randrange(-30, 31) / 8 for _ in range(rows)]
        codes = [rng.randrange(-128, 128) for _ in range(rows * cols)]
        blob = b"UBELQ8\0\1" + struct.pack(">III", rows, cols, divisor) + bytes(c & 255 for c in codes)
        expected = [math.fsum([bias[r]] + [codes[r * cols + c] * x[c] / divisor
                                           for c in range(cols)]) for r in range(rows)]
        body = ["{", vec("x", [literal(v) for v in x]), vec("bias", [literal(v) for v in bias]),
                vec("blob", [str(v) for v in blob], "u8"),
                "match native_inference::infer_q8_dense(&x, &blob, &bias) {",
                f"Some(out) => {{ if out.len() != {rows} {{ return false; }}"]
        for i, v in enumerate(expected):
            # Neumaier accumulation and fsum may differ in the last bit.
            tol = max(abs(v) * 2e-15, 1e-14)
            body.append(f"{{ let err: f64 = out[{i}] - {literal(v)}; "
                        f"if err != err || err < -{literal(tol)} || err > {literal(tol)} {{ return false; }} }}")
        body += ["}, None => { return false; }, }", "}"]
        cases.append("\n".join(body))
    # A zero code must not mask a nonfinite activation.
    return """
fn pow2(exponent: i32) -> f64 {
    let mut x: f64 = 1.0; let mut e: i32 = exponent;
    while e > 0 { x = x * 2.0; e = e - 1; }
    while e < 0 { x = x * 0.5; e = e + 1; }
    x
}
fn check() -> bool {
""" + "\n".join(cases) + """
let mut x: Vec<f64> = Vec::new(); x.push(0.0); x.push(1.0);
let mut bias: Vec<f64> = Vec::new(); bias.push(0.0); bias.push(0.0);
""" + vec("blob", [str(v) for v in b"UBELQ8\0\1" + struct.pack(">III", 2, 2, 1) + bytes([0, 1, 2, 0])], "u8") + """
let zero: f64 = 0.0;
x[0] = 1.0 / zero;
if native_inference::infer_q8_dense(&x, &blob, &bias).is_some() { return false; }
x[0] = zero / zero;
if native_inference::infer_q8_dense(&x, &blob, &bias).is_some() { return false; }
x[0] = 1.0; bias[1] = 1.0 / zero;
if native_inference::infer_q8_dense(&x, &blob, &bias).is_some() { return false; }
bias[1] = 0.0; x[0] = pow2(1023) * 1.5;
// Two individually finite terms overflow the running sum.
x[1] = x[0]; blob[20] = 1u8; blob[21] = 1u8;
if native_inference::infer_q8_dense(&x, &blob, &bias).is_some() { return false; }
x[1] = -x[0]; blob[21] = 255u8;
if native_inference::infer_q8_dense(&x, &blob, &bias).is_some() { return false; }
x[0] = -x[0]; x[1] = x[0]; blob[21] = 1u8;
if native_inference::infer_q8_dense(&x, &blob, &bias).is_some() { return false; }
// Reset row zero so this case reaches the overflowing product in row one.
x[0] = -x[0]; x[1] = 1.0; blob[20] = 0u8; blob[21] = 1u8;
blob[22] = 127u8;
if native_inference::infer_q8_dense(&x, &blob, &bias).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-q8-dense-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Q8 dense: scalar fsum oracle and nonfinite/overflow rejection passed")


if __name__ == "__main__":
    main()
