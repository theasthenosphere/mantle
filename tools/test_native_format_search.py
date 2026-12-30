#!/usr/bin/env python3
"""Check decimal interval search against an independent Python integer oracle."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle


def oracle(center, lower, upper, inclusive):
    # Enumerate all decimal grids using integer division, then choose the
    # closest representable point, with ties toward the larger magnitude.
    for shift in range(len(str(upper)), -1, -1):
        unit = 10 ** shift
        lo = (lower + unit - 1) // unit if inclusive else lower // unit + 1
        hi = upper // unit if inclusive else (upper - 1) // unit
        if lo <= hi:
            candidate = min(hi, max(lo, (center + unit // 2) // unit))
            while candidate and candidate % 10 == 0:
                candidate //= 10
                shift += 1
            return candidate, shift
    raise AssertionError('validated center must be feasible')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', type=Path, required=True)
    args = parser.parse_args()
    rng = random.Random(0x5CA1E)
    cases = []
    for pad in (0, 1, 2, 9, 10, 19, 100, 750, 1080):
        for i in range(16):
            center = rng.randrange(10, 1000000000)
            radius = rng.randrange(1, min(center, 10000))
            lower = center - (0 if i % 4 == 0 else radius)
            upper = center + (0 if i % 4 == 1 else radius + i)
            inclusive = i % 4 in (0, 1) or bool(i % 2)
            suffix = rng.randrange(10) if pad else 0
            cases.append((center, lower, upper, pad, suffix, inclusive))
    # Exact grid endpoints, zero, decimal carries, and halfway choices.
    cases.extend((n, lo, hi, pad, 0, inc)
                 for n, lo, hi in ((0, 0, 0), (5, 0, 10), (15, 10, 20),
                                   (99, 98, 101), (1000, 999, 1001),
                                   (12345, 12345, 12345))
                 for pad in (0, 17, 1000)
                 for inc in (False, True)
                 if inc or lo < n < hi)

    expected = []
    for n, lo, hi, pad, suffix, inc in cases:
        scale = 10 ** pad
        candidate, shift = oracle(n * scale + suffix, lo * scale + suffix,
                                  hi * scale + suffix, inc)
        digits = [int(c) for c in str(candidate)[::-1]]
        digest = 0
        for digit in digits + [0] * (1100 - len(digits)):
            digest = (digest * 31 + digit) % 1000000007
        expected.append((len(digits), shift, digest))

    # Dense prefixes with very narrow intervals force the binary-search path.
    # Vary the number of trailing zeros to exercise restoration at shifts
    # well below the initial scan and near the scan/search boundary.
    trailing = (0, 1, 23, 24, 25, 100, 500, 900)
    dense_expected = []
    for k, zeroes in enumerate(trailing):
        length = zeroes + 100
        value = 10 ** (length - 1) + 5 * 10 ** zeroes
        value += sum(((i * 7 + k) % 10) * 10 ** i for i in range(zeroes + 1, length - 1))
        candidate, shift = oracle(value, value - 10 ** zeroes, value + 10 ** zeroes, k % 2 == 0)
        digits = [int(c) for c in str(candidate)[::-1]]
        digest = 0
        for digit in digits + [0] * (1100 - len(digits)):
            digest = (digest * 31 + digit) % 1000000007
        dense_expected.append((len(digits), shift, digest))

    def array(values, typ):
        return '[' + ', '.join(str(v).lower() for v in values) + ']'

    n = len(cases)
    cols = list(zip(*cases))
    ex = list(zip(*expected))
    entry = f"""
fn digits(out: &mut [u8; 1100], prefix: u64, pad: usize, suffix: u64) -> usize {{
    let mut i = pad;
    let mut v = prefix;
    if pad > 0 {{ out[0] = suffix as u8; }}
    while v > 0 {{ out[i] = (v % 10) as u8; v = v / 10; i = i + 1; }}
    while i > 1 && out[i - 1] == 0 {{ i = i - 1; }}
    if i == 0 {{ return 1; }}
    i
}}
fn main() -> i32 {{
    let centers: [u64; {n}] = {array(cols[0], 'u64')};
    let lowers: [u64; {n}] = {array(cols[1], 'u64')};
    let uppers: [u64; {n}] = {array(cols[2], 'u64')};
    let pads: [usize; {n}] = {array(cols[3], 'usize')};
    let suffixes: [u64; {n}] = {array(cols[4], 'u64')};
    let inclusive: [bool; {n}] = {array(cols[5], 'bool')};
    let lengths: [usize; {n}] = {array(ex[0], 'usize')};
    let shifts: [usize; {n}] = {array(ex[1], 'usize')};
    let hashes: [u64; {n}] = {array(ex[2], 'u64')};
    let mut k: usize = 0;
    while k < {n} {{
        let mut a: [u8; 1100] = [0; 1100];
        let mut b: [u8; 1100] = [0; 1100];
        let mut c: [u8; 1100] = [0; 1100];
        let mut out: [u8; 1100] = [0; 1100];
        let mut shift: [usize; 1] = [0; 1];
        let nn = digits(&mut a, centers[k], pads[k], suffixes[k]);
        let ln = digits(&mut b, lowers[k], pads[k], suffixes[k]);
        let hn = digits(&mut c, uppers[k], pads[k], suffixes[k]);
        let length = native_numeric::decimal_shortest_interval(&mut out, &mut shift, &a, nn, &b, ln, &c, hn, inclusive[k]);
        if length != lengths[k] || shift[0] != shifts[k] {{ return 1; }}
        let mut hash: u64 = 0;
        let mut i: usize = 0;
        while i < 1100 {{ hash = (hash * 31 + (out[i] as u64)) % 1000000007; i = i + 1; }}
        if hash != hashes[k] {{ return 2; }}
        k = k + 1;
    }}
    let zeroes: [usize; 8] = {array(trailing, 'usize')};
    let dense_lengths: [usize; 8] = {array([x[0] for x in dense_expected], 'usize')};
    let dense_shifts: [usize; 8] = {array([x[1] for x in dense_expected], 'usize')};
    let dense_hashes: [u64; 8] = {array([x[2] for x in dense_expected], 'u64')};
    k = 0;
    while k < 8 {{
        let mut a: [u8; 1100] = [0; 1100];
        let mut b: [u8; 1100] = [0; 1100];
        let mut c: [u8; 1100] = [0; 1100];
        let mut out: [u8; 1100] = [0; 1100];
        let mut shift: [usize; 1] = [0; 1];
        let z = zeroes[k];
        let len = z + 100;
        a[z] = 5; b[z] = 4; c[z] = 6;
        let mut i = z + 1;
        while i + 1 < len {{
            let digit = ((i * 7 + k) % 10) as u8;
            a[i] = digit; b[i] = digit; c[i] = digit; i = i + 1;
        }}
        a[i] = 1; b[i] = 1; c[i] = 1;
        let size = native_numeric::decimal_shortest_interval(&mut out, &mut shift, &a, len, &b, len, &c, len, k % 2 == 0);
        if size != dense_lengths[k] || shift[0] != dense_shifts[k] {{ return 3; }}
        let mut hash: u64 = 0;
        i = 0;
        while i < 1100 {{ hash = (hash * 31 + (out[i] as u64)) % 1000000007; i = i + 1; }}
        if hash != dense_hashes[k] {{ return 4; }}
        k = k + 1;
    }}
    0
}}
"""
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        source, binary = directory / 'test.ub', directory / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print(f'Passed {n + len(trailing)} independent integer interval-search cases')


if __name__ == '__main__':
    main()
