#!/usr/bin/env python3
"""Check cached-scale Q8 matvec against an independent Python IEEE-half oracle."""
import argparse
import math
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def source():
    n, rows = 160, 4
    # Include zero activation blocks, signs, and differing rounded half scales.
    x = [0.0 if 32 <= i < 64 else ((i * 17 % 73) - 36) / 13 for i in range(n)]
    quantized = []
    for start in range(0, n, 32):
        values = x[start:start + 32]
        scale = struct.unpack("<e", struct.pack("<e", max(map(abs, values)) / 127))[0]
        inv = 1.0 / scale if scale else 0.0
        codes = [max(-127, min(127, int(math.copysign(abs(v * inv) + 0.5, v))))
                 for v in values]
        quantized.append((scale, codes))
    packed = bytearray(b"prefix!")
    expected = []
    scales = (0.0, 0.5, -0.25, 2.0, 2 ** -24, 65504.0)
    for row in range(rows):
        total = 0.0
        for block in range(n // 32):
            scale = scales[(row * 3 + block) % len(scales)]
            codes = [((i * 31 + row * 19 + block * 7) % 256) - 128 for i in range(32)]
            packed.extend(struct.pack("<e", scale))
            packed.extend(v & 255 for v in codes)
            xs, xc = quantized[block]
            total += (scale * xs) * sum(a * b for a, b in zip(codes, xc))
        expected.append(total)
    packed.extend(b"tail")
    checks = "\n".join(f"if out[{i}] != ({v!r}) {{ return false; }}"
                       for i, v in enumerate(expected))
    return "fn check() -> bool {\n" + \
        vec("x", [repr(v) for v in x]) + "\n" + \
        vec("w", [str(v) for v in packed], "u8") + "\n" + \
        vec("plain", [str(v) for v in packed[7:-4]], "u8") + f"""
match native_inference::infer_q8_0_matmul(&x, &plain, {n}, {rows}) {{
    Some(out) => {{
        if out.len() != {rows} {{ return false; }}
        {checks}
    }},
    None => {{ return false; }},
}}
match native_inference::infer_q8_0_matmul_slice(&x, &w, 7, {n}, {rows}) {{
    Some(out) => {{
        if out.len() != {rows} {{ return false; }}
        {checks}
    }},
    None => {{ return false; }},
}}
""" + """
// Nonfinite packed scales and activations must still fail closed.
w[7] = 0u8; w[8] = 124u8;
if native_inference::infer_q8_0_matmul_slice(&x, &w, 7, 160, 4).is_some() { return false; }
w[8] = 0u8;
let zero: f64 = 0.0;
x[0] = zero / zero;
if native_inference::infer_q8_0_matmul_slice(&x, &w, 7, 160, 4).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-q8-scales-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Cached Q8 scales: Python half oracle, offsets and nonfinite guards passed")


if __name__ == "__main__":
    main()
