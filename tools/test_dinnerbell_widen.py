#!/usr/bin/env python3
"""Exhaustive raw widening parity; optionally compare the pinned DinnerBell C source."""
import argparse
import ctypes
import hashlib
from pathlib import Path
import struct
import subprocess
import tempfile

from build_native_modules import bundle

SOURCE_SHA256 = 'cf903d11cf7e1870bd2e9194c7d3f2e4d105fb0906a297707b20a4ceb2753ab1'
MOD = 1_000_000_007


def half(h):
    # struct supplies the finite IEEE conversion. Handle NaNs as bits so that
    # Python's float transport cannot quiet a signaling payload.
    if h & 0x7c00 == 0x7c00:
        return ((h & 0x8000) << 16) | 0x7f800000 | ((h & 1023) << 13)
    return struct.unpack('<I', struct.pack('<f', struct.unpack('<e', struct.pack('<H', h))[0]))[0]


def extract(text, name):
    start = text.index('float ' + name + '(')
    opening = text.index('{', start)
    depth = 1
    for pos in range(opening + 1, len(text)):
        depth += (text[pos] == '{') - (text[pos] == '}')
        if not depth:
            return text[start:pos + 1]
    raise ValueError('unterminated function')


def check_c(source, root):
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != SOURCE_SHA256:
        raise SystemExit('DinnerBell source digest changed')
    text = data.decode()
    wrapper = root / 'oracle.c'
    wrapper.write_text('#include <stdint.h>\n#include <string.h>\n' +
                       extract(text, 'f16_to_f32') + '\n' + extract(text, 'bf16_to_f32') + '''
uint32_t oracle(uint16_t h, int bf) {
    float f = bf ? bf16_to_f32(h) : f16_to_f32(h);
    uint32_t bits; memcpy(&bits, &f, 4); return bits;
}
''')
    lib = root / 'oracle.so'
    subprocess.run(['cc', '-std=c11', '-O2', '-shared', '-fPIC', str(wrapper), '-o', str(lib)], check=True)
    oracle = ctypes.CDLL(str(lib)).oracle
    oracle.argtypes = [ctypes.c_uint16, ctypes.c_int]
    oracle.restype = ctypes.c_uint32
    for h in range(65536):
        if oracle(h, 0) != half(h) or oracle(h, 1) != h << 16:
            raise SystemExit(f'C oracle mismatch at {h:04x}')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--compiler', required=True, type=Path)
    p.add_argument('--source', type=Path, help='optional pinned conversion_ops.c for C differential')
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        if args.source:
            check_c(args.source, root)
        checkpoints = []
        for high in range(256):
            a = b = 0
            for h in range(high << 8, (high + 1) << 8):
                a = (a * 65599 + half(h)) % MOD
                b = (b * 65599 + (h << 16)) % MOD
            checkpoints.append(f'if high == {high} && (a != {a} || b != {b}) {{ return 1; }}')
        entry = root / 'test.ub'
        entry.write_text('''fn main() -> i32 {
    let mut high: u64 = 0;
    while high < 256 {
        let mut low: u64 = 0;
        let mut a: u64 = 0;
        let mut b: u64 = 0;
        while low < 256 {
            let h = ((high << 8u64) | low) as u16;
            let x = native_numeric::binary16_bits_to_binary32_raw(h);
            let y = native_numeric::bfloat16_bits_to_binary32_raw(h);
            a = (a * 65599 + (x as u64)) % 1000000007;
            b = (b * 65599 + (y as u64)) % 1000000007;
            low = low + 1;
        }
''' + '\n'.join(checkpoints) + '''
        high = high + 1;
    }
    0
}
''')
        entry.write_text(bundle(entry))
        binary = root / 'test.elf'
        subprocess.run([str(args.compiler.resolve()), str(entry), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print('Passed 131072 raw widening cases (256 block digests per format)' +
          (' and exhaustive pinned C comparison' if args.source else ''))


if __name__ == '__main__':
    main()
