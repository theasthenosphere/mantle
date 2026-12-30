#!/usr/bin/env python3
"""Exhaustively check binary16 decoding against Python's IEEE half decoder."""
import argparse
import math
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle

MOD = 1_000_000_007


def expected_groups():
    groups = []
    for high in range(256):
        digest = 0
        for low in range(256):
            bits = high * 256 + low
            value = struct.unpack("<e", bits.to_bytes(2, "little"))[0]
            if not math.isfinite(value):
                digest = (digest * 31 + 999999937) % MOD
            else:
                # Finite half values are exact integer multiples of 2^-24.
                magnitude = int(abs(value) * (1 << 24))
                sign = int(math.copysign(1.0, value) < 0)
                digest = (digest * 31 + magnitude % MOD) % MOD
                digest = (digest * 31 + sign) % MOD
        groups.append(digest)
    return groups


def source():
    expected = ", ".join(f"{value}u64" for value in expected_groups())
    return f"""
fn main() -> i32 {{
    let expected: [u64; 256] = [{expected}];
    let mut high: u32 = 0u32;
    while high < 256u32 {{
        let mut low: u32 = 0u32;
        let mut digest: u64 = 0u64;
        while low < 256u32 {{
            let bits = high * 256u32 + low;
            match native_inference::infer_f16_bits_to_f64(bits) {{
                None => {{
                    if ((bits >> 10u32) & 31u32) != 31u32 {{ return 4; }}
                    digest = (digest * 31 + 999999937) % 1000000007;
                }},
                Some(value) => {{
                    if ((bits >> 10u32) & 31u32) == 31u32 {{ return 5; }}
                    let sign = if value < 0.0 || (value == 0.0 && (1.0 / value) < 0.0) {{ 1u64 }} else {{ 0u64 }};
                    let magnitude = if value < 0.0 {{ -value }} else {{ value }};
                    let scaled = (magnitude * 16777216.0) as u64;
                    digest = (digest * 31 + scaled % 1000000007) % 1000000007;
                    digest = (digest * 31 + sign) % 1000000007;
                    match native_inference::infer_f64_to_f16_bits(value) {{
                        Some(roundtrip) => {{ if roundtrip != bits {{ return 2; }} }},
                        None => {{ return 3; }},
                    }}
                }},
            }}
            low = low + 1u32;
        }}
        if digest != expected[high as usize] {{ return 1; }}
        high = high + 1u32;
    }}
    match native_inference::infer_f16_bits_to_f64(0xabcd3c00u32) {{
        Some(v) => {{ if v != 1.0 {{ return 6; }} }},
        None => {{ return 7; }},
    }}
    0
}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        entry, binary = directory / "test.ub", directory / "test.elf"
        entry.write_text(source())
        entry.write_text(bundle(entry))
        subprocess.run([str(args.compiler.resolve()), str(entry), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print("All 65536 binary16 patterns match the IEEE oracle; finite values round-trip")


if __name__ == "__main__":
    main()
