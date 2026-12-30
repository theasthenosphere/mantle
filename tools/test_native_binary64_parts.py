#!/usr/bin/env python3
"""Check binary64 decomposition against Python's IEEE unpacking and frexp."""
import argparse
import math
from pathlib import Path
import struct
import subprocess
import tempfile
from build_native_modules import bundle


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--compiler', required=True, type=Path)
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        entry = root / 'test.ub'
        cases = []
        for exponent in range(2048):
            for fraction in (0, 1, (1 << 51), (1 << 52) - 1):
                for sign in (0, 1):
                    bits = (sign << 63) | (exponent << 52) | fraction
                    x = struct.unpack('>d', bits.to_bytes(8, 'big'))[0]
                    if math.isnan(x):
                        kind, m, e, boundary = 3, 0, 0, 0
                    elif math.isinf(x):
                        kind, m, e, boundary = 2, 0, 0, 0
                    elif x == 0:
                        kind, m, e, boundary = 0, 0, 0, 0
                    else:
                        f, power = math.frexp(abs(x))
                        # Recover the exact integer significand at binary64
                        # precision, with subnormals measured in 2**-1074.
                        shift = max(power - 53, -1074)
                        m = int(math.ldexp(f, power - shift))
                        e = shift + 1074
                        boundary = int(m == 1 << 52 and shift > -1074)
                        kind = 1
                    cases.append((bits, kind, sign, m, e, boundary))
        # Emit bounded loops over exponents to keep compiler input small.
        lines = ['fn main() -> i32 {', 'let mut be: u64 = 0u64;',
                 'let fracs: [u64; 4] = [0u64, 1u64, 0x8000000000000u64, 0xfffffffffffffu64];',
                 'let mut fields: [u64; 4] = [0u64; 4];',
                 'while be < 2048u64 {', 'let mut j: usize = 0;',
                 'while j < 4 {', 'let mut s: u64 = 0u64;', 'while s < 2u64 {',
                 'let bits = (s << 63u64) | (be << 52u64) | fracs[j];',
                 'let kind = native_numeric::binary64_format_parts(bits, &mut fields);',
                 'let mut expected: u32 = 1u32;',
                 'if be == 2047u64 { expected = if j == 0 { 2u32 } else { 3u32 }; }',
                 'else if be == 0u64 && j == 0 { expected = 0u32; }',
                 'if kind != expected || fields[0] != s { return 1; }',
                 'if kind == 1u32 {',
                 'let m = if be == 0u64 { fracs[j] } else { fracs[j] | (1u64 << 52u64) };',
                 'let e = if be == 0u64 { 0u64 } else { be - 1u64 };',
                 'let b = if j == 0 && be > 1u64 { 1u64 } else { 0u64 };',
                 'if fields[1] != m || fields[2] != e || fields[3] != b { return 2; }',
                 '} else { if fields[1] != 0u64 || fields[2] != 0u64 || fields[3] != 0u64 { return 3; } }',
                 's = s + 1u64; } j = j + 1; } be = be + 1u64; } 0 }']
        # Cross-check the mathematical oracle against the field identities
        # used by the compact native loop for every case.
        for bits, kind, sign, m, e, boundary in cases:
            be, frac = (bits >> 52) & 2047, bits & ((1 << 52) - 1)
            if kind == 1:
                assert (m, e, boundary) == (frac | ((1 << 52) if be else 0),
                                             max(be - 1, 0), int(frac == 0 and be > 1))
        entry.write_text(bundle(_write(root / 'entry.ub', '\n'.join(lines))))
        binary = root / 'test.elf'
        subprocess.run([str(args.compiler.resolve()), str(entry), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print('Passed 16384 binary64 decomposition cases')


def _write(path, text):
    path.write_text(text)
    return path


if __name__ == '__main__':
    main()
