#!/usr/bin/env python3
"""Check RoPE rotations and atomic rejection of invalid numerical inputs."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec
from test_rope_head_reuse import rotate


def source():
    q, k = [float(i - 3) for i in range(8)], [float(2*i - 3) for i in range(4)]
    qr, kr = rotate(q, 4, 7, 8), rotate(k, 4, 7, 4)
    checks = []
    for name, values in (("q", qr), ("k", kr)):
        checks.extend(f"if {name}[{i}] != {name}[{i}] || {name}[{i}] < {v-1e-10:.12f} || {name}[{i}] > {v+1e-10:.12f} {{ return false; }}"
                      for i, v in enumerate(values))
    return "fn check() -> bool {\n" + vec("q", [repr(v) for v in q]) + "\n" + \
        vec("k", [repr(v) for v in k]) + "\n" + """
if !native_inference::infer_rope_apply(&mut q, &mut k, 8, 4, 4, 7) { return false; }
""" + "\n".join(checks) + """
let mut a: Vec<f64> = Vec::new(); let mut b: Vec<f64> = Vec::new();
a.push(1.0); a.push(2.0); b.push(3.0); b.push(4.0);
let z: f64 = 0.0;
b[1] = 1.0 / z;
if native_inference::infer_rope_apply(&mut a, &mut b, 2, 2, 2, 1) ||
   a[0] != 1.0 || a[1] != 2.0 || b[0] != 3.0 { return false; }
b[1] = 4.0; a[1] = z / z;
if native_inference::infer_rope_apply(&mut a, &mut b, 2, 2, 2, 1) ||
   a[0] != 1.0 || b[0] != 3.0 || b[1] != 4.0 { return false; }
let mut huge: f64 = 1.5; let mut i: usize = 0;
while i < 1023 { huge = huge * 2.0; i = i + 1; }
a[0] = 1.0; a[1] = 2.0; b[0] = huge; b[1] = -huge;
if native_inference::infer_rope_apply(&mut a, &mut b, 2, 2, 2, 1) ||
   a[0] != 1.0 || a[1] != 2.0 || b[0] != huge || b[1] != -huge { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-rope-finite-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("RoPE finite: Python trig oracle and atomic nonfinite/overflow rejection passed")


if __name__ == "__main__":
    main()
