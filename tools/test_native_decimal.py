#!/usr/bin/env python3
"""Compare the Mantle port against the original static C formatter helper."""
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
        wrapper.write_text(f'#include "{SOURCE}"\nint oracle(const big *a, int t) {{ return big_low_zero(a, t); }}\n')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        oracle.argtypes = [ctypes.POINTER(Big), ctypes.c_int]
        oracle.restype = ctypes.c_int
        digest = 0
        for case in range(256):
            n = (case * 53) % 1101
            t = (0, 1, n // 2, n, n + 1, 1100, 1101)[case % 7]
            a = Big()
            a.n = n
            for i in range(1100):
                if case % 4 == 1:
                    a.d[i] = int(i == (case * 29) % 1100)
                elif case % 4 == 2:
                    a.d[i] = 7 if i >= (case * 17) % 1101 and i % 3 == 0 else 0
                elif case % 4 == 3:
                    a.d[i] = (i * 13 + case) % 10 if i % 7 == 0 else 0
            digest = (digest * 31 + oracle(ctypes.byref(a), t)) % 1000000007
        entry = f"""
fn main() -> i32 {{
    let mut case: usize = 0;
    let mut digest: u64 = 0;
    while case < 256 {{
        let n = (case * 53) % 1101;
        let t = if case % 7 == 0 {{ 0 }} else if case % 7 == 1 {{ 1 }}
            else if case % 7 == 2 {{ n / 2 }} else if case % 7 == 3 {{ n }}
            else if case % 7 == 4 {{ n + 1 }} else if case % 7 == 5 {{ 1100 }} else {{ 1101 }};
        let mut digits: [u8; 1100] = [0; 1100];
        let mut i: usize = 0;
        while i < 1100 {{
            if case % 4 == 1 && i == (case * 29) % 1100 {{ digits[i] = 1; }}
            if case % 4 == 2 && i >= (case * 17) % 1101 && i % 3 == 0 {{ digits[i] = 7; }}
            if case % 4 == 3 && i % 7 == 0 {{ digits[i] = ((i * 13 + case) % 10) as u8; }}
            i = i + 1;
        }}
        let result = native_numeric::decimal_low_zero(&digits, n, t);
        let value: u64 = if result {{ 1 }} else {{ 0 }};
        digest = (digest * 31 + value) % 1000000007;
        case = case + 1;
    }}
    if digest != {digest} {{ return 1; }}
    let zero: [u8; 1100] = [0; 1100];
    if native_numeric::decimal_low_zero(&zero, 1101, 0) {{ return 2; }}
    0
}}
"""
        source, binary = root / 'test.ub', root / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print('Passed 256 C formatter helper differential cases and invalid-length guard')


if __name__ == '__main__':
    main()
