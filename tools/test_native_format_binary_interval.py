#!/usr/bin/env python3
"""Check exact binary64 intervals and composed formatting against independent oracles.

Intervals use Python Fraction and adjacent IEEE encodings. Rendering calls the
pinned original C formatter. This is a native helper test, not runtime ABI proof.
"""
import argparse
import ctypes
from fractions import Fraction
import hashlib
from pathlib import Path
import random
import struct
import subprocess
import tempfile

from build_native_modules import ROOT, bundle

SOURCE = ROOT / 'ubeloer_primitives/self_compiler/emit/runtime/fmt_f64_shortest.c'
SHA256 = 'd33b588fb7b1c437f77ccc38ff4c94bd57c6943a45d2c8078f93005a0c2ec9e1'
MASK = (1 << 63) - 1
CASES = [
    1, 2, (1 << 52) - 1, 1 << 52, (1 << 52) + 1,
    0x3fd5555555555555, 0x3fefffffffffffff, 0x3ff0000000000000,
    0x3ff0000000000001, 0x4000000000000000, 0x4330000000000000,
    0x7fefffffffffffff, 0x7fe0000000000000, 0xbff8000000000000,
    0, 1 << 63, 0x7ff0000000000000, 0xfff0000000000000,
    0x7ff8000000000001, 0xfff0000000000001,
]
# Deterministic sample of exponent, mantissa and sign combinations.
_rng = random.Random(0xdec1a1)
CASES.extend(_rng.getrandbits(64) for _ in range(64))
# Exercise both sides of the 10-power chunk boundaries in interval scaling.
# Include exact powers of two (asymmetric bounds), odd significands, and both
# signs. The Fraction oracle derives bounds from adjacent encodings.
for power in (0, 1, 9, 10, 11, 19, 20, 21, 100, 1022):
    for be in (1075 + power, 1076 - power):
        if 1 <= be <= 2046:
            CASES.extend((be << 52, (1 << 63) | (be << 52) | 1))
CASES.extend((0x0000000000000003, 0x800fffffffffffff))
# Neighbours of decimal powers exercise changes in the displayed exponent.
# The adjacent encodings of powers of two exercise asymmetric midpoints.
for exponent in (-323, -308, -100, -23, -7, -1, 0, 1, 15, 16, 22, 23, 100, 308):
    bits = int.from_bytes(struct.pack('>d', float(f'1e{exponent}')), 'big')
    CASES.extend(bits + delta for delta in (-2, -1, 0, 1, 2) if bits + delta > 0)
for exponent in (-1022, -1000, -100, -1, 0, 1, 52, 53, 100, 1023):
    bits = (exponent + 1023) << 52
    CASES.extend(bits + delta for delta in (-1, 0, 1))


def value(bits):
    return Fraction.from_float(struct.unpack('>d', bits.to_bytes(8, 'big'))[0])


def fold(d, x):
    return (d * 31 + x) % 1000000007


def digits(n):
    return [int(c) for c in str(n)[::-1]]


def interval(bits):
    mag = bits & MASK
    if mag == 0 or mag >= 0x7ff0000000000000:
        return None
    be, frac = mag >> 52, mag & ((1 << 52) - 1)
    biased = max(be - 1, 0)
    scale = (1 if biased >= 1074 else 1075 - biased) + int(frac == 0 and be > 1)
    v = value(mag)
    prev = value(mag - 1)
    nxt = value(mag + 1) if mag < 0x7fefffffffffffff else Fraction(1 << 1024)
    vals = (v, (prev + v) / 2, (v + nxt) / 2)
    scaled = [x * 10 ** scale for x in vals]
    assert all(x.denominator == 1 for x in scaled)
    ds = [digits(int(x)) for x in scaled]
    m = frac | ((1 << 52) if be else 0)
    return ds, [*(len(x) for x in ds), scale, int(m % 2 == 0)]


def shortest_value(bits):
    """Independent rational shortest-decimal oracle; ties between decimals go up."""
    mag = bits & MASK
    if mag == 0 or mag >= 0x7ff0000000000000:
        return None
    v = value(mag)
    prev = value(mag - 1)
    nxt = value(mag + 1) if mag < 0x7fefffffffffffff else Fraction(1 << 1024)
    lo, hi = (prev + v) / 2, (v + nxt) / 2
    inclusive = mag % 2 == 0
    # Find floor(log10(v)) without floating-point logarithms.
    exponent = len(str(v.numerator)) - len(str(v.denominator))
    unit = Fraction(10) ** exponent
    if v < unit:
        exponent -= 1
    for precision in range(1, 18):
        unit = Fraction(10) ** (exponent - precision + 1)
        lower, upper = lo / unit, hi / unit
        first = -(-lower.numerator // lower.denominator)
        last = upper.numerator // upper.denominator
        if not inclusive:
            if lower.denominator == 1:
                first += 1
            if upper.denominator == 1:
                last -= 1
        if first <= last:
            scaled = v / unit
            nearest = (2 * scaled.numerator + scaled.denominator) // (2 * scaled.denominator)
            result = min(last, max(first, nearest)) * unit
            return -result if bits >> 63 else result
    raise AssertionError(f'no 17-digit candidate for {bits:016x}')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--compiler', required=True, type=Path)
    args = p.parse_args()
    if hashlib.sha256(SOURCE.read_bytes()).hexdigest() != SHA256:
        raise SystemExit('Pinned C formatter changed')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        c, so = root / 'oracle.c', root / 'oracle.so'
        c.write_text(f'#include "{SOURCE}"\nunsigned long oracle(uint64_t bits, char *out) {{ return fmt_f64_bits(bits, out); }}\n')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(c), '-o', str(so)], check=True)
        oracle = ctypes.CDLL(str(so)).oracle
        oracle.argtypes = [ctypes.c_uint64, ctypes.POINTER(ctypes.c_ubyte)]
        oracle.restype = ctypes.c_ulong
        expected_interval = expected_format = 0
        formats = []
        for bits in CASES:
            result = interval(bits)
            if result is None:
                expected_interval = fold(expected_interval, 0)
            else:
                ds, meta = result
                expected_interval = fold(expected_interval, 1)
                for x in meta:
                    expected_interval = fold(expected_interval, x)
                for seq in ds:
                    for x in seq:
                        expected_interval = fold(expected_interval, x)
            out = (ctypes.c_ubyte * 1410)(*([165] * 1410))
            n = oracle(bits, out)
            expected_value = shortest_value(bits)
            if expected_value is not None:
                rendered = bytes(out[:n]).decode('ascii')
                if Fraction(rendered) != expected_value:
                    raise AssertionError(
                        f'{bits:016x}: C output {rendered} disagrees with rational shortest oracle')
            single = fold(0, n)
            for x in out:
                single = fold(single, x)
            formats.append(single)
            expected_format = fold(expected_format, single)
        literals = ', '.join(f'{x}u64' for x in CASES)
        hashes = ', '.join(f'{x}u64' for x in formats)
        entry = f"""
fn main() -> i32 {{
    let cases: [u64; {len(CASES)}] = [{literals}];
    let hashes: [u64; {len(CASES)}] = [{hashes}];
    let mut id: u64 = 0u64;
    let mut fd: u64 = 0u64;
    let mut k: usize = 0;
    while k < {len(CASES)} {{
        let mut a: [u8; 1100] = [0; 1100];
        let mut b: [u8; 1100] = [0; 1100];
        let mut c: [u8; 1100] = [0; 1100];
        let mut meta: [usize; 5] = [0; 5];
        let mut init_i: usize = 0;
        while init_i < 1100 {{
            a[init_i] = 165; b[init_i] = 165; c[init_i] = 165;
            init_i = init_i + 1;
        }}
        init_i = 0;
        while init_i < 5 {{ meta[init_i] = 165; init_i = init_i + 1; }}
        let ok = native_numeric::binary64_decimal_interval(cases[k], &mut a, &mut b, &mut c, &mut meta);
        id = (id * 31 + (ok as u64)) % 1000000007;
        if ok == 1u32 {{
            let mut i: usize = 0;
            while i < 5 {{ id = (id * 31 + (meta[i] as u64)) % 1000000007; i = i + 1; }}
            i = 0;
            while i < meta[0] {{ id = (id * 31 + (a[i] as u64)) % 1000000007; i = i + 1; }}
            i = 0;
            while i < meta[1] {{ id = (id * 31 + (b[i] as u64)) % 1000000007; i = i + 1; }}
            i = 0;
            while i < meta[2] {{ id = (id * 31 + (c[i] as u64)) % 1000000007; i = i + 1; }}
        }} else {{
            let mut i: usize = 0;
            while i < 1100 {{
                if a[i] != 165 {{ return 3; }}
                if b[i] != 165 {{ return 4; }}
                if c[i] != 165 {{ return 5; }}
                i = i + 1;
            }}
            i = 0;
            while i < 5 {{ if meta[i] != 165 {{ return 6; }} i = i + 1; }}
        }}
        let mut out: [u8; 1410] = [0; 1410];
        let mut init: usize = 0;
        while init < 1410 {{ out[init] = 165; init = init + 1; }}
        let n = native_numeric::format_binary64_decimal(cases[k], &mut out);
        let mut single = (n as u64) % 1000000007;
        let mut j: usize = 0;
        while j < 1410 {{ single = (single * 31 + (out[j] as u64)) % 1000000007; j = j + 1; }}
        if single != hashes[k] {{ return (k + 10) as i32; }}
        fd = (fd * 31 + single) % 1000000007;
        k = k + 1;
    }}
    if id != {expected_interval}u64 {{ return 1; }}
    if fd != {expected_format}u64 {{ return 2; }}
    0
}}
"""
        src, binary = root / 'test.ub', root / 'test.elf'
        src.write_text(bundle(_write(root / 'entry.ub', entry)))
        subprocess.run([str(args.compiler.resolve()), str(src), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=240)
    print(f'Passed {len(CASES)} exact interval and composed C-format cases')


def _write(path, text):
    path.write_text(text)
    return path


if __name__ == '__main__':
    main()
