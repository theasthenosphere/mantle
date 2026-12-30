#!/usr/bin/env python3
"""Compare the Mantle special-value formatter with the pinned C implementation."""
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
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        oracle.argtypes = [ctypes.c_uint64, ctypes.POINTER(ctypes.c_ubyte)]
        oracle.restype = ctypes.c_ulong
        digest = 0
        for case in range(520):
            sign = (case % 2) << 63
            kind = case % 8
            if kind < 2:
                magnitude = 0
            elif kind < 4:
                magnitude = 0x7ff0000000000000
            elif kind < 6:
                magnitude = 0x7ff0000000000000 | ((case + 1) * 0x1001001001)
            else:
                magnitude = (1, 0x0010000000000000, 0x3ff0000000000000,
                             0x7fefffffffffffff)[(case // 8) % 4]
            out = (ctypes.c_ubyte * 5)(*([165] * 5))
            n = oracle(sign | magnitude, out)
            digest = (digest * 31 + n) % 1000000007
            for byte in out:
                digest = (digest * 31 + byte) % 1000000007
        entry = f"""
fn main() -> i32 {{
    let mut case: u64 = 0;
    let mut digest: u64 = 0;
    while case < 520 {{
        let sign = (case % 2) << 63u64;
        let kind = case % 8;
        let mut magnitude: u64 = 0;
        if kind < 2 {{ magnitude = 0; }}
        else if kind < 4 {{ magnitude = 0x7ff0000000000000u64; }}
        else if kind < 6 {{ magnitude = 0x7ff0000000000000u64 | ((case + 1) * 0x1001001001u64); }}
        else {{
            let which = (case / 8) % 4;
            if which == 0 {{ magnitude = 1; }}
            else if which == 1 {{ magnitude = 0x0010000000000000u64; }}
            else if which == 2 {{ magnitude = 0x3ff0000000000000u64; }}
            else {{ magnitude = 0x7fefffffffffffffu64; }}
        }}
        let mut out: [u8; 5] = [0; 5];
        let mut i: usize = 0;
        while i < 5 {{ out[i] = 165; i = i + 1; }}
        let n = native_numeric::format_f64_special(sign | magnitude, &mut out);
        digest = (digest * 31 + (n as u64)) % 1000000007;
        i = 0;
        while i < 5 {{
            digest = (digest * 31 + (out[i] as u64)) % 1000000007;
            i = i + 1;
        }}
        case = case + 1;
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
    print('Passed 520 special-value C oracle cases with exact output framing and finite guards')


if __name__ == '__main__':
    main()
