#!/usr/bin/env python3
"""Check interval selection plus positional layout with Python integer arithmetic."""
import argparse
from pathlib import Path
import random
import subprocess
import tempfile

from build_native_modules import bundle


def expected(center, lo, hi, inclusive, scale, negative):
    # Search decimal grids from coarsest to finest; ties go upward.
    for shift in range(len(str(hi)), -1, -1):
        unit = 10 ** shift
        low = (lo + unit - 1) // unit if inclusive else lo // unit + 1
        high = hi // unit if inclusive else (hi - 1) // unit
        if low <= high:
            value = min(high, max(low, (center + unit // 2) // unit))
            break
    while value % 10 == 0:
        value //= 10
        shift += 1
    digits = str(value)
    exp = shift - scale
    if exp >= 0:
        result = digits + '0' * exp
    elif len(digits) > -exp:
        result = digits[:exp] + '.' + digits[exp:]
    else:
        result = '0.' + '0' * (-exp - len(digits)) + digits
    return (('-' if negative else '') + result).encode()


def digest(data):
    h = len(data)
    for byte in data + b'\0' + bytes([165]) * (1410 - len(data) - 1):
        h = (h * 31 + byte) % 1000000007
    return h


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', required=True, type=Path)
    args = parser.parse_args()
    rng = random.Random(0x1A7017)
    cases = []
    for scale in (0, 1, 2, 6, 18, 100, 1074):
        for j in range(12):
            center = rng.randrange(100, 1000000000)
            radius = rng.randrange(2, min(center, 100000))
            inclusive = j % 2 == 0
            lo = center if inclusive and j % 3 == 0 else center - radius
            hi = center if inclusive and j % 3 == 1 else center + radius + 1
            negative = j % 4 >= 2
            cases.append((center, lo, hi, inclusive, scale, negative))
    # Decimal grid endpoints, halfway ties, and carry into a new digit.
    for center, lo, hi in ((15, 10, 20), (99, 98, 101), (995, 990, 1001),
                           (1001, 999, 1003), (1250, 1200, 1300)):
        for inclusive in (False, True):
            for scale in (0, 2, 6):
                cases.append((center, lo, hi, inclusive, scale, True))
    def array(values):
        return '[' + ', '.join(str(v).lower() for v in values) + ']'
    columns = list(zip(*cases))
    hashes = [digest(expected(*case)) for case in cases]
    n = len(cases)
    entry = f'''
fn main() -> i32 {{
    let centers: [u64; {n}] = {array(columns[0])};
    let lows: [u64; {n}] = {array(columns[1])};
    let highs: [u64; {n}] = {array(columns[2])};
    let closed: [bool; {n}] = {array(columns[3])};
    let scales: [i32; {n}] = {array(columns[4])};
    let signs: [bool; {n}] = {array(columns[5])};
    let hashes: [u64; {n}] = {array(hashes)};
    let mut k: usize = 0;
    while k < {n} {{
        let mut a: [u8; 1100] = [0; 1100];
        let mut b: [u8; 1100] = [0; 1100];
        let mut c: [u8; 1100] = [0; 1100];
        let nn = native_numeric::decimal_set_u64(&mut a, centers[k]);
        let ln = native_numeric::decimal_set_u64(&mut b, lows[k]);
        let hn = native_numeric::decimal_set_u64(&mut c, highs[k]);
        let mut digits: [u8; 1100] = [0; 1100];
        let mut shift: [usize; 1] = [0; 1];
        let size = native_numeric::decimal_shortest_interval(&mut digits, &mut shift, &a, nn, &b, ln, &c, hn, closed[k]);
        if size == 0 {{ return 1; }}
        let mut out: [u8; 1410] = [0; 1410];
        let mut fill: usize = 0;
        while fill < 1410 {{ out[fill] = 165; fill = fill + 1; }}
        let exp = (shift[0] as i32) - scales[k];
        let length = native_numeric::format_decimal_digits(&digits, size, exp, signs[k], &mut out);
        if length == 0 {{ return 2; }}
        let mut hash = length as u64;
        let mut i: usize = 0;
        while i < 1410 {{ hash = (hash * 31 + (out[i] as u64)) % 1000000007; i = i + 1; }}
        if hash != hashes[k] {{ return (k + 10) as i32; }}
        k = k + 1;
    }}
    0
}}
'''
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src, binary = root / 'test.ub', root / 'test.elf'
        src.write_text(entry)
        src.write_text(bundle(src))
        subprocess.run([str(args.compiler.resolve()), str(src), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print(f'Passed {n} independent interval and layout cases')


if __name__ == '__main__':
    main()
