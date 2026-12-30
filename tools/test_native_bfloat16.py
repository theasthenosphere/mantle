#!/usr/bin/env python3
"""Differential BF16 encoding tests using integer quotient/remainder rounding."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle

MOD = 1_000_000_007
LOW = (0, 1, 0x7fff, 0x8000, 0x8001, 0xffff)


def narrow(bits):
    high, low = divmod(bits, 65536)
    if high & 0x7f80 == 0x7f80:
        return high | 0x40 if bits & 0x7fffff else high
    return high + int(low > 32768 or (low == 32768 and high % 2 == 1))


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--compiler', required=True, type=Path)
    args = p.parse_args()
    digest = 0
    for high in range(65536):
        for low in LOW:
            digest = (digest * 65599 + narrow(high * 65536 + low)) % MOD
    entry = f"""
fn main() -> i32 {{
    let mut high: u32 = 0;
    let mut digest: u64 = 0;
    let lows: [u32; 6] = [0, 1, 32767, 32768, 32769, 65535];
    while high < 65536 {{
        let wide = native_numeric::bfloat16_bits_to_binary32(high as u16);
        let expected = if (high & 0x7f80u32) == 0x7f80u32 && (high & 0x7fu32) != 0 {{
            (high | 0x40u32) << 16u32
        }} else {{ high << 16u32 }};
        if wide != expected {{ return 1; }}
        if (native_numeric::binary32_bits_to_bfloat16(wide) as u32) != (expected >> 16u32) {{ return 2; }}
        let mut j: usize = 0;
        while j < 6 {{
            let bits = (high << 16u32) | lows[j];
            let n = native_numeric::binary32_bits_to_bfloat16(bits);
            digest = (digest * 65599 + (n as u64)) % 1000000007;
            j = j + 1;
        }}
        high = high + 1;
    }}
    if digest != {digest} {{ return 3; }}
    0
}}
"""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source, binary = root / 'test.ub', root / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print('Passed exhaustive BF16 widening and 393216 binary32 boundary cases')


if __name__ == '__main__':
    main()
