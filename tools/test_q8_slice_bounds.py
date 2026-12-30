#!/usr/bin/env python3
"""Compare Q8 packed dot products with Python and probe range boundaries."""
import argparse
import math
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def block(scale, codes):
    return struct.pack("<e", scale) + bytes(c & 255 for c in codes)


def dot(a, b):
    total = 0.0
    for off in range(0, len(a), 34):
        da, db = struct.unpack_from("<e", a, off)[0], struct.unpack_from("<e", b, off)[0]
        av = struct.unpack_from("32b", a, off + 2)
        bv = struct.unpack_from("32b", b, off + 2)
        total += da * db * sum(x * y for x, y in zip(av, bv))
    return total


def quantize(x):
    result = b""
    for off in range(0, len(x), 32):
        values = x[off:off+32]
        scale = struct.unpack("<e", struct.pack("<e", max(map(abs, values)) / 127))[0]
        codes = [0 if scale == 0 else max(-127, min(127, int(math.copysign(abs(v / scale) + 0.5, v))))
                 for v in values]
        result += block(scale, codes)
    return result


def source():
    a = block(0.5, [i-16 for i in range(32)]) + block(-0.25, [127-i*3 for i in range(32)])
    b = block(2.0, [15-i for i in range(32)]) + block(0.125, [i-20 for i in range(32)])
    x = [(i % 19 - 9) / 8 for i in range(64)]
    expected = [dot(a, quantize(x)), dot(b, quantize(x))]
    return "fn check() -> bool {\n" + \
        vec("a", [str(v) for v in b"abc" + a + b"tail"], "u8") + "\n" + \
        vec("b", [str(v) for v in b"z" + b], "u8") + "\n" + \
        vec("packed", [str(v) for v in b"abc" + a + b + b"end"], "u8") + "\n" + \
        vec("x", [repr(v) for v in x]) + f"""
match native_inference::infer_q8_0_vec_dot(&a, 3, &b, 1, 2) {{
    Some(v) => {{ if v != {dot(a, b)!r} {{ return false; }} }}, None => {{ return false; }},
}}
match native_inference::infer_q8_0_matmul_slice(&x, &packed, 3, 64, 2) {{
    Some(v) => {{
        if v.len() != 2 {{ return false; }}
        let d0: f64 = v[0] - ({expected[0]!r}); let d1: f64 = v[1] - ({expected[1]!r});
        if d0 != d0 || d1 != d1 || d0 < -1e-8 || d0 > 1e-8 || d1 < -1e-8 || d1 > 1e-8 {{ return false; }}
    }},
    None => {{ return false; }},
}}
""" + """
let max: u64 = 18446744073709551615u64;
let huge: usize = max as usize;
if native_inference::infer_q8_0_vec_dot(&a, huge, &b, 1, 1).is_some() ||
   native_inference::infer_q8_0_vec_dot(&a, 3, &b, huge, 1).is_some() ||
   native_inference::infer_q8_0_vec_dot(&a, 3, &b, 1, huge).is_some() ||
   native_inference::infer_q8_0_vec_dot(&a, 3, &b, 1, 3).is_some() ||
   native_inference::infer_q8_0_vec_dot(&a, 3, &b, 1, 0).is_some() { return false; }
if native_inference::infer_q8_0_matmul_slice(&x, &packed, huge, 64, 1).is_some() ||
   native_inference::infer_q8_0_matmul_slice(&x, &packed, 3, 64, huge).is_some() ||
   native_inference::infer_q8_0_matmul_slice(&x, &packed, 7, 64, 2).is_some() { return false; }
a[3] = 0u8; a[4] = 124u8;
if native_inference::infer_q8_0_vec_dot(&a, 3, &b, 1, 2).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-q8-bounds-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Q8 slice bounds: Python dot/matvec oracle and overflow/truncation rejection passed")


if __name__ == "__main__":
    main()
