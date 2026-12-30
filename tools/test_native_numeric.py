#!/usr/bin/env python3
"""Check scalar IEEE encoding conversions against Python's struct half format."""
import argparse
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle

MOD = 1_000_000_007


def widen(h):
    if h & 0x7c00 == 0x7c00 and h & 0x03ff:
        return ((h & 0x8000) << 16) | 0x7f800000 | ((h & 1023) << 13) | 0x00400000
    value = struct.unpack('<e', struct.pack('<H', h))[0]
    return struct.unpack('<I', struct.pack('<f', value))[0]


def narrow(bits):
    if bits & 0x7f800000 == 0x7f800000 and bits & 0x007fffff:
        return ((bits >> 16) & 0x8000) | 0x7c00 | ((bits & 0x007fffff) >> 13) | 0x0200
    value = struct.unpack('<f', struct.pack('<I', bits))[0]
    try:
        return struct.unpack('<H', struct.pack('<e', value))[0]
    except OverflowError:
        return ((bits >> 16) & 0x8000) | 0x7c00


def digest(values):
    result = 0
    for value in values:
        result = (result * 65599 + value) % MOD
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--compiler', required=True, type=Path)
    args = p.parse_args()
    wide_hash = digest(widen(h) for h in range(65536))
    x = 123456789
    values = []
    for _ in range(30000):
        x = (x * 1664525 + 1013904223) % (1 << 32)
        values.append(narrow(x))
    narrow_hash = digest(values)
    entry = f"""
fn main() -> i32 {{
    let mut h: u32 = 0;
    let mut wide_hash: u64 = 0;
    while h < 65536 {{
        let w = native_numeric::binary16_bits_to_binary32(h as u16);
        wide_hash = (wide_hash * 65599 + (w as u64)) % 1000000007;
        let back = native_numeric::binary32_bits_to_binary16(w);
        let expected = if (h & 0x7c00u32) == 0x7c00u32 && (h & 1023u32) != 0 {{ h | 0x0200u32 }} else {{ h }};
        if (back as u32) != expected {{ return 1; }}
        h = h + 1;
    }}
    if wide_hash != {wide_hash} {{ return 2; }}
    let mut x: u64 = 123456789;
    let mut narrow_hash: u64 = 0;
    let mut i: u32 = 0;
    while i < 30000 {{
        x = (x * 1664525 + 1013904223) % 4294967296;
        let n = native_numeric::binary32_bits_to_binary16(x as u32);
        narrow_hash = (narrow_hash * 65599 + (n as u64)) % 1000000007;
        i = i + 1;
    }}
    if narrow_hash != {narrow_hash} {{ return 3; }}
    // Every adjacent positive finite half pair, midpoint and neighboring f32s.
    h = 0;
    while h < 0x7bff {{
        let a = native_numeric::binary16_bits_to_binary32(h as u16);
        let b = native_numeric::binary16_bits_to_binary32((h + 1) as u16);
        let mid: u32 = if h == 0 {{ 0x33000000 }} else {{ a + (b - a) / 2 }};
        let even: u32 = if (h & 1u32) == 0 {{ h }} else {{ h + 1 }};
        if (native_numeric::binary32_bits_to_binary16(mid - 1) as u32) != h {{ return 4; }}
        if (native_numeric::binary32_bits_to_binary16(mid) as u32) != even {{ return 5; }}
        if (native_numeric::binary32_bits_to_binary16(mid + 1) as u32) != h + 1 {{ return 6; }}
        if (native_numeric::binary32_bits_to_binary16(mid | 0x80000000u32) as u32) != (even | 0x8000u32) {{ return 7; }}
        h = h + 1;
    }}
    if native_numeric::binary32_bits_to_binary16(0x477fefff) != 0x7bff {{ return 8; }}
    if native_numeric::binary32_bits_to_binary16(0x477ff000) != 0x7c00 {{ return 9; }}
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
    print('Passed exhaustive binary16, midpoint boundaries and 30000 binary32 oracle cases')


if __name__ == '__main__':
    main()
