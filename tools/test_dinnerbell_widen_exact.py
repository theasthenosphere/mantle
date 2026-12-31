#!/usr/bin/env python3
"""Compare every compiled Mantle widening result directly with the pinned C source."""
import argparse
import ctypes
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle
from test_dinnerbell_widen import check_c, half


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--compiler', type=Path, required=True)
    p.add_argument('--source', type=Path, help='optional pinned conversion_ops.c')
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        if args.source:
            check_c(args.source, root)
            oracle = ctypes.CDLL(str(root / 'oracle.so')).oracle
            oracle.argtypes = [ctypes.c_uint16, ctypes.c_int]
            oracle.restype = ctypes.c_uint32
        else:
            oracle = None
        entry = root / 'test.ub'
        entry.write_text('''fn main() -> i32 {
    let mut h: u32 = 0;
    while h < 65536 {
        let a = native_numeric::binary16_bits_to_binary32_raw(h as u16);
        let b = native_numeric::bfloat16_bits_to_binary32_raw(h as u16);
        println!("{} {} {}", h, a, b);
        h = h + 1;
    }
    0
}
''')
        entry.write_text(bundle(entry))
        binary = root / 'test.elf'
        subprocess.run([str(args.compiler.resolve()), str(entry), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        run = subprocess.run([str(binary)], capture_output=True, check=True, timeout=120)
        lines = run.stdout.splitlines()
        if len(lines) != 65536:
            raise AssertionError(f'expected 65536 lines, got {len(lines)}')
        for h, line in enumerate(lines):
            expected = (h, oracle(h, 0), oracle(h, 1)) if oracle else (h, half(h), h << 16)
            actual = tuple(map(int, line.split()))
            if actual != expected:
                raise AssertionError(f'{h:04x}: {actual} != {expected}')
    print('131072 exact widening comparisons passed' + (' against pinned C' if args.source else ' against Python'))


if __name__ == '__main__':
    main()
