#!/usr/bin/env python3
"""Compare positional decimal layout against the verbatim pinned C block."""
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
    p = argparse.ArgumentParser()
    p.add_argument('--compiler', required=True, type=Path)
    args = p.parse_args()
    source_text = SOURCE.read_text()
    if hashlib.sha256(SOURCE.read_bytes()).hexdigest() != SHA256:
        raise SystemExit('C formatter source changed; review the port and update its provenance')
    # Extract the original rendering block unchanged. Supply its local variables
    # in a wrapper, avoiding a second handwritten implementation of the oracle.
    start = source_text.index('    int exp10 = t - S;\n    char *p = out;')
    marker = '    return (unsigned long)(p - out);'
    end = source_text.index(marker, start) + len(marker)
    block = source_text[start:end]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wrapper, lib = root / 'oracle.c', root / 'oracle.so'
        wrapper.write_text(f'''#include "{SOURCE}"
unsigned long oracle(const unsigned char *digits, int n, int e10, int sign, char *out) {{
    big q;
    q.n = n;
    for (int i = 0; i < n; i++) q.d[i] = digits[i];
    int t = e10, S = 0;
{block}
}}
''')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        oracle.argtypes = [ctypes.POINTER(ctypes.c_ubyte), ctypes.c_int, ctypes.c_int,
                           ctypes.c_int, ctypes.POINTER(ctypes.c_ubyte)]
        oracle.restype = ctypes.c_ulong
        lengths = (1, 2, 19, 1099, 1100)
        exponents = (-1074, -1100 + 27, -20, -19, -2, -1, 0, 1, 308)
        digest = 0
        for case in range(390):
            if case < 270:
                n = lengths[case % 5]
                exp = exponents[(case * 7 + case // 5) % 9]
            else:
                j = case - 270
                n = lengths[j % 5]
                exp = -(n + (j // 5) % 3 - 1)
                if exp < -1074:
                    exp = -1074
            digits = (ctypes.c_ubyte * 1100)()
            for i in range(1100):
                digits[i] = ((i * 13 + case) % 10 if case < 270
                             else (0 if (case - 270) // 15 % 2 == 0 else 9))
            out = (ctypes.c_ubyte * 1410)(*([165] * 1410))
            length = oracle(digits, n, exp, case % 2, out)
            digest = (digest * 31 + length) % 1000000007
            for byte in out:
                digest = (digest * 31 + byte) % 1000000007
        entry = f"""
fn main() -> i32 {{
    let lengths: [usize; 5] = [1, 2, 19, 1099, 1100];
    let exponents: [i32; 9] = [-1074, -1073, -20, -19, -2, -1, 0, 1, 308];
    let mut case: usize = 0;
    let mut digest: u64 = 0;
    while case < 390 {{
        let mut n = lengths[case % 5];
        let mut exp = exponents[(case * 7 + case / 5) % 9];
        if case >= 270 {{
            let j = case - 270;
            n = lengths[j % 5];
            exp = 0 - ((n as i32) + (((j / 5) % 3) as i32) - 1);
            if exp < -1074 {{ exp = -1074; }}
        }}
        let mut digits: [u8; 1100] = [0; 1100];
        let mut out: [u8; 1410] = [0; 1410];
        let mut i: usize = 0;
        while i < 1410 {{
            out[i] = 165;
            if i < 1100 {{
                if case < 270 {{ digits[i] = ((i * 13 + case) % 10) as u8; }}
                else if ((case - 270) / 15) % 2 == 0 {{ digits[i] = 0; }}
                else {{ digits[i] = 9; }}
            }}
            i = i + 1;
        }}
        let len = native_numeric::format_decimal_digits(&digits, n, exp, case % 2 == 1, &mut out);
        digest = (digest * 31 + (len as u64)) % 1000000007;
        i = 0;
        while i < 1410 {{
            digest = (digest * 31 + (out[i] as u64)) % 1000000007;
            i = i + 1;
        }}
        case = case + 1;
    }}
    if digest != {digest} {{ return 1; }}
    let mut digits: [u8; 1100] = [0; 1100];
    let mut out: [u8; 1410] = [0; 1410];
    let mut i: usize = 0;
    while i < 1410 {{ out[i] = 7; i = i + 1; }}
    if native_numeric::format_decimal_digits(&digits, 0, 0, false, &mut out) != 0 {{ return 2; }}
    if native_numeric::format_decimal_digits(&digits, 1101, 0, false, &mut out) != 0 {{ return 3; }}
    if native_numeric::format_decimal_digits(&digits, 1, -1075, false, &mut out) != 0 {{ return 4; }}
    if native_numeric::format_decimal_digits(&digits, 1, 309, false, &mut out) != 0 {{ return 5; }}
    digits[0] = 10;
    if native_numeric::format_decimal_digits(&digits, 1, 0, false, &mut out) != 0 {{ return 6; }}
    i = 0;
    while i < 1410 {{ if out[i] != 7 {{ return 7; }} i = i + 1; }}
    0
}}
"""
        source, binary = root / 'test.ub', root / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print('Passed 390 C layout cases with full-buffer parity and invalid guards')


if __name__ == '__main__':
    main()
