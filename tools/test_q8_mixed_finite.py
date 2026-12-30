#!/usr/bin/env python3
"""Check mixed Q8 matvec against scalar dequantization and finite guards."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle
from test_native_modules import vec


def block(scale, codes):
    return struct.pack("<e", scale) + bytes(c & 255 for c in codes)


def source():
    x = [(i % 17 - 8) / 8 for i in range(64)]
    rows = []
    expected = []
    for row in range(3):
        payload = b""
        total = 0.0
        for b in range(2):
            scale = (0.5, -0.25, 2.0)[(row + b) % 3]
            codes = [((c * 23 + row * 17 + b * 11) % 256) - 128 for c in range(32)]
            payload += block(scale, codes)
            total += scale * sum(code * x[b*32+c] for c, code in enumerate(codes))
        rows.append(payload)
        expected.append(total)
    plain = b"".join(rows)
    checks = "\n".join(f"if out[{i}] != {value!r} {{ return false; }}"
                       for i, value in enumerate(expected))
    return "fn check() -> bool {\n" + vec("x", [repr(v) for v in x]) + "\n" + \
        vec("plain", [str(v) for v in plain], "u8") + "\n" + \
        vec("packed", [str(v) for v in b"prefix" + plain + b"tail"], "u8") + f"""
match native_inference::infer_q8_0_matmul_f64(&x, &plain, 64, 3) {{
    Some(out) => {{ if out.len() != 3 {{ return false; }}
{checks}
    }}, None => {{ return false; }},
}}
match native_inference::infer_q8_0_matmul_f64_slice(&x, &packed, 6, 64, 3) {{
    Some(out) => {{ if out.len() != 3 {{ return false; }}
{checks}
    }}, None => {{ return false; }},
}}
""" + """
if native_inference::infer_q8_0_matmul_f64(&x, &packed, 64, 3).is_some() { return false; }
let zero: f64 = 0.0;
x[0] = zero / zero;
if native_inference::infer_q8_0_matmul_f64(&x, &plain, 64, 3).is_some() ||
   native_inference::infer_q8_0_matmul_f64_slice(&x, &packed, 6, 64, 3).is_some() { return false; }
x[0] = 1.0 / zero;
if native_inference::infer_q8_0_matmul_f64(&x, &plain, 64, 3).is_some() { return false; }
// A finite activation can overflow the product with a finite Q8 weight.
let mut huge: f64 = 1.5; let mut i: usize = 0;
while i < 1023 { huge = huge * 2.0; i = i + 1; }
x[0] = huge;
let mut one: Vec<u8> = Vec::new(); one.push(0u8); one.push(60u8); one.push(127u8);
i = 1; while i < 32 { one.push(0u8); i = i + 1; }
let mut short: Vec<f64> = Vec::new(); short.push(huge);
i = 1; while i < 32 { short.push(0.0); i = i + 1; }
if native_inference::infer_q8_0_matmul_f64(&short, &one, 32, 1).is_some() ||
   native_inference::infer_q8_0_matmul_f64_slice(&short, &one, 0, 32, 1).is_some() { return false; }
true
}
fn main() -> i32 { if check() { 0 } else { 1 } }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-mixed-finite-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("Mixed Q8 matvec: scalar oracle and nonfinite/overflow rejection passed")


if __name__ == "__main__":
    main()
