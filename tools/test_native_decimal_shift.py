#!/usr/bin/env python3
"""Compare the Mantle decimal shift with the original C formatter helper."""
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
        wrapper.write_text(f'#include "{SOURCE}"\nvoid oracle(big *r, const big *a, int t) {{ big_shift10(r, a, t); }}\n')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        oracle.argtypes = [ctypes.POINTER(Big), ctypes.POINTER(Big), ctypes.c_int]
        oracle.restype = None
        digest = 0
        for case in range(256):
            a, out = Big(), Big()
            a.n = (case * 53) % 1101
            t = (0, 1, max(0, a.n - 1), a.n, a.n + 1, 1100, 100000)[case % 7]
            for i in range(1100):
                if case % 4 == 1:
                    a.d[i] = int(i == (case * 29) % 1100)
                elif case % 4 == 2:
                    a.d[i] = (i * 13 + case) % 10 if i % 7 == 0 else 0
                elif case % 4 == 3:
                    a.d[i] = 9 if i < a.n // 2 else 0
                out.d[i] = 9
            oracle(ctypes.byref(out), ctypes.byref(a), t)
            digest = (digest * 31 + out.n) % 1000000007
            for byte in out.d:
                digest = (digest * 31 + byte) % 1000000007
        entry = f"""
fn main() -> i32 {{
    let mut case: usize = 0;
    let mut digest: u64 = 0;
    while case < 256 {{
        let n = (case * 53) % 1101;
        let t = if case % 7 == 0 {{ 0 }} else if case % 7 == 1 {{ 1 }}
            else if case % 7 == 2 {{ if n > 0 {{ n - 1 }} else {{ 0 }} }}
            else if case % 7 == 3 {{ n }} else if case % 7 == 4 {{ n + 1 }}
            else if case % 7 == 5 {{ 1100 }} else {{ 100000 }};
        let mut a: [u8; 1100] = [0; 1100];
        let mut out: [u8; 1100] = [9; 1100];
        let mut i: usize = 0;
        while i < 1100 {{
            out[i] = 9;
            if case % 4 == 1 && i == (case * 29) % 1100 {{ a[i] = 1; }}
            if case % 4 == 2 && i % 7 == 0 {{ a[i] = ((i * 13 + case) % 10) as u8; }}
            if case % 4 == 3 && i < n / 2 {{ a[i] = 9; }}
            i = i + 1;
        }}
        let len = native_numeric::decimal_shift10(&mut out, &a, n, t);
        digest = (digest * 31 + (len as u64)) % 1000000007;
        i = 0;
        while i < 1100 {{
            digest = (digest * 31 + (out[i] as u64)) % 1000000007;
            i = i + 1;
        }}
        case = case + 1;
    }}
    if digest != {digest} {{ return 1; }}
    let mut out: [u8; 1100] = [9; 1100];
    let a: [u8; 1100] = [0; 1100];
    out[0] = 9; out[1099] = 9;
    if native_numeric::decimal_shift10(&mut out, &a, 1101, 0) != 0 {{ return 2; }}
    if out[0] != 9 || out[1099] != 9 {{ return 3; }}
    0
}}
"""
        source, binary = root / 'test.ub', root / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print('Passed 256 C decimal shift cases, full-buffer parity and invalid-length guard')


if __name__ == '__main__':
    main()
