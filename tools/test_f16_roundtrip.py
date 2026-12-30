#!/usr/bin/env python3
"""Check every binary16 encoding and selected rounding boundaries on native Mantle."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle


def literal(value: float) -> str:
    """Construct an exact dyadic value without long decimal parsing."""
    if value == 0.0:
        return "-0.0" if struct.pack("<d", value)[-1] & 128 else "0.0"
    numerator, denominator = value.as_integer_ratio()
    return f"({numerator}.0 / {denominator}.0)"


def source() -> str:
    checks = []
    # Python's struct binary16 conversion is the independent rounding oracle.
    for value in (0.0, -0.0, 2**-25, 3 * 2**-25, 2**-14,
                  1.0 + 2**-11, 1.0 + 3 * 2**-11,
                  -(1.0 + 3 * 2**-11), 65504.0):
        expected = struct.unpack("<H", struct.pack("<e", value))[0]
        checks.append(f"""
match native_inference::infer_f64_to_f16_bits({literal(value)}) {{
    Some(bits) => {{ if bits != {expected}u32 {{ return false; }} }},
    None => {{ return false; }},
}}
""")
    return """
fn check_all() -> bool {
    let mut bits: u32 = 0u32;
    while bits < 65536u32 {
        if ((bits >> 10) & 31u32) == 31u32 {
            match native_inference::infer_f16_bits_to_f64(bits) {
                Some(_) => { return false; }, None => {},
            }
        } else {
            let value: f64 = match native_inference::infer_f16_bits_to_f64(bits) {
                Some(v) => v, None => { return false; },
            };
            match native_inference::infer_f64_to_f16_bits(value) {
                Some(encoded) => { if encoded != bits { return false; } },
                None => { return false; },
            }
        }
        bits = bits + 1u32;
    }
""" + "\n".join(checks) + """
    true
}
fn main() -> i32 { if check_all() { 0 } else { 1 } }
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mantle-f16-") as tmp:
        root = Path(tmp)
        entry, unit, binary = root / "entry.ub", root / "unit.ub", root / "probe"
        entry.write_text(source())
        unit.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(unit), str(binary)],
                       check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("F16: 63,488 finite round trips, 2,048 nonfinite rejections, "
          "9 independent rounding vectors passed")


if __name__ == "__main__":
    main()
