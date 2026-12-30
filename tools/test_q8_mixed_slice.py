#!/usr/bin/env python3
"""Compare packed mixed-precision Q8_0 slice matvec with a Python oracle."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def source():
    cases = []
    for n, d in ((32, 3), (64, 2), (96, 1)):
        x = [(i % 13 - 6) / 8 for i in range(n)]
        payload = bytearray()
        expected = []
        for row in range(d):
            total = 0.0
            for block in range(n // 32):
                scale = (0.5, -2.0, 2**-24)[(row + block) % 3]
                codes = [((i * 37 + row * 19 + block * 7) % 256) - 128
                         for i in range(32)]
                payload.extend(struct.pack("<e", scale))
                payload.extend(c & 255 for c in codes)
                total += scale * sum(c * x[block * 32 + i] for i, c in enumerate(codes))
            expected.append(total)
        body = [vec("x", [repr(v) for v in x]),
                vec("packed", [str(b) for b in b"abc" + payload + b"tail"], "u8"),
                vec("plain", [str(b) for b in payload], "u8"),
                f"match native_inference::infer_q8_0_matmul_f64_slice(&x, &packed, 3, {n}, {d}) {{",
                "Some(y) => {", f"if y.len() != {d} {{ return false; }}"]
        body += [f"if y[{i}] != {v!r} {{ return false; }}" for i, v in enumerate(expected)]
        body += [f"match native_inference::infer_q8_0_matmul_f64(&x, &plain, {n}, {d}) {{",
                 "Some(z) => {", f"if z.len() != {d} {{ return false; }}"]
        body += [f"if z[{i}] != y[{i}] {{ return false; }}" for i in range(d)]
        body += ["}, None => { return false; }, }", "}, None => { return false; }, }"]
        body += [f"if native_inference::infer_q8_0_matmul_f64_slice(&x, &packed, {off}, {nn}, {dd}).is_some() {{ return false; }}"
                 for off, nn, dd in ((0, 0, d), (0, n - 1, d), (0, n, 0),
                                      (0, n + 32, d), (999999, n, d), (3, n, d + 1))]
        cases.append("{\n" + "\n".join(body) + "\n}")
    return "fn check() -> bool {\n" + "\n".join(cases) + """
let mut x: Vec<f64> = Vec::new();
let mut bad: Vec<u8> = Vec::new();
bad.push(0u8); bad.push(124u8); // positive infinity scale
let mut i: usize = 0;
while i < 32 { x.push(1.0); bad.push(0u8); i = i + 1; }
if native_inference::infer_q8_0_matmul_f64_slice(&x, &bad, 0, 32, 1).is_some() { return false; }
let huge: u64 = 18446744073709551615u64;
if native_inference::infer_q8_0_matmul_f64_slice(&x, &bad, huge as usize, 32, 1).is_some() ||
   native_inference::infer_q8_0_matmul_f64_slice(&x, &bad, 0, 32, huge as usize).is_some() { return false; }
bad[1] = 126u8; // NaN scale
if native_inference::infer_q8_0_matmul_f64_slice(&x, &bad, 0, 32, 1).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-q8-slice-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)],
                       check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Q8_0 mixed slices: 3 oracle and full-matvec comparisons, invalid inputs passed")


if __name__ == "__main__":
    main()
