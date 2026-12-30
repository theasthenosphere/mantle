#!/usr/bin/env python3
"""Differential test for the C formatter's length-first decimal comparison."""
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
        wrapper.write_text(f'#include "{SOURCE}"\nint oracle(const big *a, const big *b) {{ return big_cmp(a, b); }}\n')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        oracle.argtypes = [ctypes.POINTER(Big), ctypes.POINTER(Big)]
        oracle.restype = ctypes.c_int
        digest = 0
        for case in range(256):
            a, b = Big(), Big()
            a.n = (case * 53) % 1101
            b.n = (a.n + 1) % 1101 if case % 4 == 1 else a.n
            for i in range(1100):
                kind = case % 6
                if kind in (1, 5):
                    a.d[i] = b.d[i] = (i * 13 + case) % 10 if i % 7 == 0 else 0
                    if kind == 1 and i == (case * 29) % 1100:
                        b.d[i] = (a.d[i] + 1) % 10
                elif kind == 2 and i == 0:
                    b.d[i] = 1
                elif kind == 3 and i == 1099:
                    a.d[i] = 9
                elif kind == 4:
                    a.d[i] = int(i == 0)
                    b.d[i] = int(i == 1099)
            digest = (digest * 31 + oracle(ctypes.byref(a), ctypes.byref(b)) + 1) % 1000000007
        entry = f"""
fn main() -> i32 {{
    let mut case: usize = 0;
    let mut digest: u64 = 0;
    while case < 256 {{
        let an = (case * 53) % 1101;
        let bn = if case % 4 == 1 {{ (an + 1) % 1101 }} else {{ an }};
        let mut a: [u8; 1100] = [0; 1100];
        let mut b: [u8; 1100] = [0; 1100];
        let mut i: usize = 0;
        while i < 1100 {{
            let kind = case % 6;
            if kind == 1 || kind == 5 {{
                if i % 7 == 0 {{
                    a[i] = ((i * 13 + case) % 10) as u8;
                    b[i] = a[i];
                }}
                if kind == 1 && i == (case * 29) % 1100 {{ b[i] = (a[i] + 1) % 10; }}
            }}
            if kind == 2 && i == 0 {{ b[i] = 1; }}
            if kind == 3 && i == 1099 {{ a[i] = 9; }}
            if kind == 4 {{
                if i == 0 {{ a[i] = 1; }}
                if i == 1099 {{ b[i] = 1; }}
            }}
            i = i + 1;
        }}
        let result = native_numeric::decimal_cmp(&a, an, &b, bn);
        digest = (digest * 31 + ((result + 1) as u64)) % 1000000007;
        case = case + 1;
    }}
    if digest != {digest} {{ return 1; }}
    let zero: [u8; 1100] = [0; 1100];
    if native_numeric::decimal_cmp(&zero, 1101, &zero, 0) != 2 {{ return 2; }}
    if native_numeric::decimal_cmp(&zero, 0, &zero, 1101) != 2 {{ return 3; }}
    0
}}
"""
        source, binary = root / 'test.ub', root / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print('Passed 256 C decimal comparison cases and bounds guards')


if __name__ == '__main__':
    main()
