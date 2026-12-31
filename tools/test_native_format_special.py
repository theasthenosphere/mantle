#!/usr/bin/env python3
"""Compare special-value formatting with C and check binary64 decomposition."""
import argparse
import ctypes
import hashlib
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import ROOT, bundle

SOURCE = ROOT / 'ubeloer_primitives/self_compiler/emit/runtime/fmt_f64_shortest.c'
SHA256 = 'd33b588fb7b1c437f77ccc38ff4c94bd57c6943a45d2c8078f93005a0c2ec9e1'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', required=True, type=Path)
    args = parser.parse_args()
    if hashlib.sha256(SOURCE.read_bytes()).hexdigest() != SHA256:
        raise SystemExit('C formatter source changed; review the port and update its provenance')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wrapper, lib = root / 'oracle.c', root / 'oracle.so'
        wrapper.write_text(f'''#include "{SOURCE}"
unsigned long oracle(uint64_t bits, char *out) {{
    uint64_t magnitude = bits & UINT64_C(0x7fffffffffffffff);
    if (magnitude != 0 && magnitude < UINT64_C(0x7ff0000000000000)) return 0;
    return fmt_f64_bits(bits, out);
}}
''')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin',
                        str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        oracle.argtypes = [ctypes.c_uint64, ctypes.POINTER(ctypes.c_ubyte)]
        oracle.restype = ctypes.c_ulong
        # Include both signs, signaling and quiet NaN payload boundaries,
        # and finite values adjacent to zero and infinity.
        magnitudes = [
            0, 1, 0x000fffffffffffff, 0x0010000000000000,
            0x0010000000000001, 0x0020000000000000,
            0x3fefffffffffffff, 0x3ff0000000000000,
            0x3ff0000000000001, 0x7fefffffffffffff,
            0x7ff0000000000000, 0x7ff0000000000001,
            0x7ff7ffffffffffff, 0x7ff8000000000000,
            0x7ff8000000000001, 0x7fffffffffffffff,
        ]
        checks = []
        for magnitude in magnitudes:
            for sign in (0, 1 << 63):
                bits = sign | magnitude
                out = (ctypes.c_ubyte * 5)(*([165] * 5))
                length = oracle(bits, out)
                expected = ' || '.join(f'out[{i}] != {byte}' for i, byte in enumerate(out))
                case_number = len(checks) + 1
                # Derive the decomposition from the IEEE encoding. The lower
                # boundary is asymmetric only at normal powers of two above
                # the smallest normal value.
                exponent, fraction = divmod(magnitude, 1 << 52)
                if exponent == 2047:
                    kind = 3 if fraction else 2
                    significand, biased, asymmetric = 0, 0, 0
                elif exponent == 0:
                    kind = 1 if fraction else 0
                    significand, biased, asymmetric = fraction, 0, 0
                else:
                    kind = 1
                    significand = (1 << 52) + fraction
                    biased = exponent - 1
                    asymmetric = int(fraction == 0 and exponent > 1)
                fields = (sign >> 63, significand, biased, asymmetric)
                parts_check = ' || '.join(
                    f'fields[{i}] != {value}u64' for i, value in enumerate(fields)
                )
                checks.append(f'''    {{
        let mut out: [u8; 5] = [165; 5];
        let n = native_numeric::format_f64_special(0x{bits:016x}u64, &mut out);
        if n != {length} || {expected} {{ return {case_number}; }}
        let mut fields: [u64; 4] = [165u64; 4];
        let kind = native_numeric::binary64_format_parts(0x{bits:016x}u64, &mut fields);
        if kind != {kind}u32 || {parts_check} {{ return {case_number + 64}; }}
    }}''')
        # Exercise a wider payload sample for both signs as well.
        digest = 0
        for case in range(520):
            bits = 0x7ff0000000000000 | ((case + 1) * 0x1001001001)
            bits |= (case % 2) << 63
            out = (ctypes.c_ubyte * 5)(*([165] * 5))
            length = oracle(bits, out)
            for value in (length, *out):
                digest = (digest * 31 + value) % 1000000007
        sample = f"""
    let mut case: u64 = 0;
    let mut digest: u64 = 0;
    while case < 520 {{
        let bits = 0x7ff0000000000000u64 | ((case + 1) * 0x1001001001u64) | ((case % 2) << 63u64);
        let mut out: [u8; 5] = [165; 5];
        let n = native_numeric::format_f64_special(bits, &mut out);
        digest = (digest * 31 + (n as u64)) % 1000000007;
        let mut i: usize = 0;
        while i < 5 {{
            digest = (digest * 31 + (out[i] as u64)) % 1000000007;
            i = i + 1;
        }}
        case = case + 1;
    }}
    if digest != {digest} {{ return 127; }}
"""
        entry = 'fn main() -> i32 {\n' + '\n'.join(checks) + sample + '\n    0\n}\n'
        source, binary = root / 'test.ub', root / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)],
                       check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print(f'Passed {len(checks)} boundary formatting and decomposition cases and 520 NaN payload samples')


if __name__ == '__main__':
    main()
