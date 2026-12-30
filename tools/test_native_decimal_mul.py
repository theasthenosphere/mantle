#!/usr/bin/env python3
"""Compare Mantle decimal multiplication with the original C formatter helper."""
import argparse
import ctypes
import hashlib
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import ROOT, bundle

SOURCE = ROOT / 'ubeloer_primitives/self_compiler/emit/runtime/fmt_f64_shortest.c'
SHA256 = 'd33b588fb7b1c437f77ccc38ff4c94bd57c6943a45d2c8078f93005a0c2ec9e1'


class Big(ctypes.Structure):
    _fields_ = [('d', ctypes.c_ubyte * 1100), ('n', ctypes.c_int)]


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--compiler', required=True, type=Path)
    args = p.parse_args()
    if hashlib.sha256(SOURCE.read_bytes()).hexdigest() != SHA256:
        raise SystemExit('C formatter source changed; review the port and update its provenance')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wrapper, lib = root / 'oracle.c', root / 'oracle.so'
        wrapper.write_text(f'#include "{SOURCE}"\nvoid oracle(big *a, unsigned m) {{ big_mul_small(a, m); }}\n')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        oracle.argtypes = [ctypes.POINTER(Big), ctypes.c_uint]
        oracle.restype = None
        digest = 0
        for case in range(256):
            a = Big()
            a.n = (1, 2, 19, 1099, 1100, (case * 53) % 1098 + 1)[case % 6]
            m = case % 11
            for i in range(1100):
                a.d[i] = (i * 13 + case) % 10
                if case % 4 == 0 and i < a.n:
                    a.d[i] = 9
                if a.n == 1100 and i == 1099:
                    a.d[i] = 0
            oracle(ctypes.byref(a), m)
            digest = (digest * 31 + a.n) % 1000000007
            for byte in a.d:
                digest = (digest * 31 + byte) % 1000000007
        entry = f"""
fn main() -> i32 {{
    let mut case: usize = 0;
    let mut digest: u64 = 0;
    while case < 256 {{
        let n = if case % 6 == 0 {{ 1 }} else if case % 6 == 1 {{ 2 }}
            else if case % 6 == 2 {{ 19 }} else if case % 6 == 3 {{ 1099 }}
            else if case % 6 == 4 {{ 1100 }} else {{ (case * 53) % 1098 + 1 }};
        let mut digits: [u8; 1100] = [0; 1100];
        let mut i: usize = 0;
        while i < 1100 {{
            digits[i] = ((i * 13 + case) % 10) as u8;
            if case % 4 == 0 && i < n {{ digits[i] = 9; }}
            if n == 1100 && i == 1099 {{ digits[i] = 0; }}
            i = i + 1;
        }}
        let len = native_numeric::decimal_mul_small(&mut digits, n, (case % 11) as u32);
        digest = (digest * 31 + (len as u64)) % 1000000007;
        i = 0;
        while i < 1100 {{
            digest = (digest * 31 + (digits[i] as u64)) % 1000000007;
            i = i + 1;
        }}
        case = case + 1;
    }}
    if digest != {digest} {{ return 1; }}
    let mut full: [u8; 1100] = [0; 1100];
    let mut i: usize = 0;
    while i < 1100 {{ full[i] = 9; i = i + 1; }}
    if native_numeric::decimal_mul_small(&mut full, 1100, 10) != 0 {{ return 2; }}
    if native_numeric::decimal_mul_small(&mut full, 1101, 1) != 0 {{ return 3; }}
    if native_numeric::decimal_mul_small(&mut full, 1, 11) != 0 {{ return 4; }}
    if native_numeric::decimal_mul_small(&mut full, 0, 1) != 0 {{ return 5; }}
    full[1099] = 10;
    if native_numeric::decimal_mul_small(&mut full, 1100, 1) != 0 {{ return 6; }}
    i = 0;
    while i < 1099 {{ if full[i] != 9 {{ return 7; }} i = i + 1; }}
    if full[1099] != 10 {{ return 8; }}
    0
}}
"""
        source, binary = root / 'test.ub', root / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print('Passed 256 C decimal multiplication cases and non-mutating guards')


if __name__ == '__main__':
    main()
