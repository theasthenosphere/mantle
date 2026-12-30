#!/usr/bin/env python3
"""Compare the Mantle zero predicate with the original C formatter helper."""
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
        wrapper.write_text(f'#include "{SOURCE}"\nint oracle(const big *a) {{ return big_is_zero(a); }}\n')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        oracle.argtypes = [ctypes.POINTER(Big)]
        oracle.restype = ctypes.c_int
        digest = 0
        lengths = (0, 1, 2, 1100, 1101)
        for n in lengths:
            for first in range(256):
                a = Big()
                a.n = n
                a.d[0] = first
                a.d[1] = 9
                a.d[1099] = 7
                digest = (digest * 31 + oracle(ctypes.byref(a))) % 1000000007
        entry = f"""
fn main() -> i32 {{
    let lengths: [usize; 5] = [0, 1, 2, 1100, 1101];
    let mut digits: [u8; 1100] = [0; 1100];
    digits[1] = 9; digits[1099] = 7;
    let mut digest: u64 = 0;
    let mut j: usize = 0;
    while j < 5 {{
        let mut first: usize = 0;
        while first < 256 {{
            digits[0] = first as u8;
            let zero = native_numeric::decimal_is_zero(&digits, lengths[j]);
            let value: u64 = if zero {{ 1 }} else {{ 0 }};
            digest = (digest * 31 + value) % 1000000007;
            first = first + 1;
        }}
        j = j + 1;
    }}
    if digest != {digest} {{ return 1; }}
    0
}}
"""
        source, binary = root / 'test.ub', root / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print('Passed 1280 C decimal zero predicate cases')


if __name__ == '__main__':
    main()
