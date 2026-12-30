#!/usr/bin/env python3
"""Compare Mantle decimal subtraction with the original C formatter helper."""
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
        wrapper.write_text(f'#include "{SOURCE}"\nvoid oracle(big *r, const big *a, const big *b) {{ big_sub(r, a, b); }}\n')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        oracle.argtypes = [ctypes.POINTER(Big)] * 3
        oracle.restype = None
        digest = 0
        lengths = (1, 2, 19, 1099, 1100)
        for case in range(256):
            a, b, out = Big(), Big(), Big()
            a.n = lengths[case % 5]
            b.n = a.n if case % 4 == 1 else min(a.n, lengths[(case * 3 + 1) % 5])
            for i in range(1100):
                a.d[i] = (i * 13 + case) % 10
                b.d[i] = (i * 7 + case * 3) % 10
                if case % 4 == 0:
                    a.d[i] = int(i == a.n - 1)
                    b.d[i] = int(i == 0)
                elif case % 4 == 1:
                    b.d[i] = a.d[i]
                elif case % 4 == 2:
                    if i == a.n - 1:
                        a.d[i], b.d[i] = 9, 0
                else:
                    a.d[i] = b.d[i] = 0
                out.d[i] = 9
            oracle(ctypes.byref(out), ctypes.byref(a), ctypes.byref(b))
            digest = (digest * 31 + out.n) % 1000000007
            for byte in out.d:
                digest = (digest * 31 + byte) % 1000000007
        entry = f"""
fn main() -> i32 {{
    let mut case: usize = 0;
    let mut digest: u64 = 0;
    let lengths: [usize; 5] = [1, 2, 19, 1099, 1100];
    while case < 256 {{
        let an = lengths[case % 5];
        let other = lengths[(case * 3 + 1) % 5];
        let bn = if case % 4 == 1 || an < other {{ an }} else {{ other }};
        let mut a: [u8; 1100] = [0; 1100];
        let mut b: [u8; 1100] = [0; 1100];
        let mut out: [u8; 1100] = [0; 1100];
        let mut i: usize = 0;
        while i < 1100 {{
            a[i] = ((i * 13 + case) % 10) as u8;
            b[i] = ((i * 7 + case * 3) % 10) as u8;
            if case % 4 == 0 {{
                a[i] = if i == an - 1 {{ 1 }} else {{ 0 }};
                b[i] = if i == 0 {{ 1 }} else {{ 0 }};
            }} else if case % 4 == 1 {{ b[i] = a[i]; }}
            else if case % 4 == 2 {{
                if i == an - 1 {{ a[i] = 9; b[i] = 0; }}
            }} else {{ a[i] = 0; b[i] = 0; }}
            out[i] = 9;
            i = i + 1;
        }}
        let len = native_numeric::decimal_sub(&mut out, &a, an, &b, bn);
        digest = (digest * 31 + (len as u64)) % 1000000007;
        i = 0;
        while i < 1100 {{
            digest = (digest * 31 + (out[i] as u64)) % 1000000007;
            i = i + 1;
        }}
        case = case + 1;
    }}
    if digest != {digest} {{ return 1; }}
    let mut a: [u8; 1100] = [0; 1100];
    let mut b: [u8; 1100] = [0; 1100];
    let mut out: [u8; 1100] = [0; 1100];
    let mut i: usize = 0;
    while i < 1100 {{ out[i] = 7; i = i + 1; }}
    b[0] = 1;
    if native_numeric::decimal_sub(&mut out, &a, 1, &b, 1) != 0 {{ return 2; }}
    if native_numeric::decimal_sub(&mut out, &a, 1101, &b, 1) != 0 {{ return 3; }}
    if native_numeric::decimal_sub(&mut out, &a, 1, &b, 2) != 0 {{ return 4; }}
    if native_numeric::decimal_sub(&mut out, &a, 1, &b, 0) != 0 {{ return 5; }}
    a[1099] = 10;
    if native_numeric::decimal_sub(&mut out, &a, 1100, &b, 1) != 0 {{ return 6; }}
    i = 0;
    while i < 1100 {{ if out[i] != 7 {{ return 7; }} i = i + 1; }}
    0
}}
"""
        source, binary = root / 'test.ub', root / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print('Passed 256 C decimal subtraction cases and non-mutating guards')


if __name__ == '__main__':
    main()
