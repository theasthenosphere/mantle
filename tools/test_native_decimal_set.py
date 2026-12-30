#!/usr/bin/env python3
"""Compare the Mantle decimal initializer with the original C formatter helper."""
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
    boundaries = {0, (1 << 64) - 1}
    for base, count in ((10, 20), (2, 64)):
        for exponent in range(count):
            for delta in (-1, 0, 1):
                value = base ** exponent + delta
                if 0 <= value < 1 << 64:
                    boundaries.add(value)
    boundaries = sorted(boundaries)
    values = list(boundaries)
    x = 123456789
    for _ in range(256):
        x = (x * 1664525 + 1013904223) % (1 << 32)
        high = x
        x = (x * 1664525 + 1013904223) % (1 << 32)
        values.append((high << 32) | x)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wrapper, lib = root / 'oracle.c', root / 'oracle.so'
        wrapper.write_text(f'#include "{SOURCE}"\nvoid oracle(big *a, uint64_t v) {{ big_set_u64(a, v); }}\n')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        oracle.argtypes = [ctypes.POINTER(Big), ctypes.c_uint64]
        oracle.restype = None
        digest = 0
        for value in values:
            out = Big()
            for i in range(1100):
                out.d[i] = 9
            oracle(ctypes.byref(out), value)
            digest = (digest * 31 + out.n) % 1000000007
            for byte in out.d:
                digest = (digest * 31 + byte) % 1000000007
        literals = ','.join(f'{v}u64' for v in boundaries)
        entry = f"""
fn main() -> i32 {{
    let boundaries: [u64; {len(boundaries)}] = [{literals}];
    let mut x: u64 = 123456789;
    let mut digest: u64 = 0;
    let mut j: usize = 0;
    while j < {len(values)} {{
        let mut value: u64 = 0;
        if j < {len(boundaries)} {{ value = boundaries[j]; }}
        else {{
            x = (x * 1664525 + 1013904223) % 4294967296;
            let high = x;
            x = (x * 1664525 + 1013904223) % 4294967296;
            value = (high << 32u64) | x;
        }}
        let mut out: [u8; 1100] = [0; 1100];
        let mut i: usize = 0;
        while i < 1100 {{ out[i] = 9; i = i + 1; }}
        let len = native_numeric::decimal_set_u64(&mut out, value);
        digest = (digest * 31 + (len as u64)) % 1000000007;
        i = 0;
        while i < 1100 {{
            digest = (digest * 31 + (out[i] as u64)) % 1000000007;
            i = i + 1;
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
    print(f'Passed {len(values)} C decimal initializer cases with full-buffer parity')


if __name__ == '__main__':
    main()
