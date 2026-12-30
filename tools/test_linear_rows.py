#!/usr/bin/env python3
"""Compare internal row projections with a scalar left-to-right oracle."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def source():
    rng = random.Random(2201)
    checks = []
    for tokens, dim, outputs, offset in ((1, 1, 1, 0), (3, 7, 5, 3), (4, 17, 9, 11),
                                         (2, 32, 13, 2)):
        x = [rng.randrange(-200, 201) / 8 for _ in range(tokens * dim)]
        w = [rng.randrange(-200, 201) / 16 for _ in range(offset + dim * outputs + 5)]
        expected = []
        for t in range(tokens):
            for r in range(outputs):
                total = 0.0
                for c in range(dim):
                    total = total + x[t * dim + c] * w[offset + r * dim + c]
                expected.append(total)
        body = ["{", vec("x", [f"({round(v * 8)}.0 / 8.0)" for v in x]), vec("w", [f"({round(v * 16)}.0 / 16.0)" for v in w]),
                f"let out = native_inference::infer_linear_rows(&x, &w, {dim}, {outputs}, {offset});",
                f"if out.len() != {len(expected)} {{ return false; }}"]
        for i, v in enumerate(expected):
            body.append(f"if out[{i}] != ({round(v * 128)}.0 / 128.0) {{ return false; }}")
        body.append("}")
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
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-linear-rows-test-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        # Export the private kernel in this temporary test bundle only.
        unit.write_text(bundle(entry).replace("fn infer_linear_rows(", "pub fn infer_linear_rows("))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Linear rows: scalar sequential oracle passed")


if __name__ == "__main__":
    main()
