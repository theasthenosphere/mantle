#!/usr/bin/env python3
"""Check the native interval selector against the pinned C formatter block."""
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
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', required=True, type=Path)
    args = parser.parse_args()
    raw = SOURCE.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise SystemExit('C formatter changed; review interval port and provenance')
    source = raw.decode()
    start = source.index('    int t = hi.n;')
    end = source.index('    if (big_is_zero(&q))', start)
    block = source[start:end]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wrapper, lib = root / 'oracle.c', root / 'oracle.so'
        wrapper.write_text(f'''#include "{SOURCE}"
unsigned long oracle(const unsigned char *nd, int nn, const unsigned char *ld, int ln,
                     const unsigned char *hd, int hn, int inclusive,
                     unsigned char *out, unsigned long *shift) {{
    big N, lo, hi;
    N.n = nn; lo.n = ln; hi.n = hn;
    for (int i = 0; i < NDIG; i++) {{
        N.d[i] = nd[i]; lo.d[i] = ld[i]; hi.d[i] = hd[i];
    }}
{block}
    for (int i = 0; i < NDIG; i++) out[i] = q.d[i];
    *shift = (unsigned long)t;
    return (unsigned long)q.n;
}}
''')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        byteptr = ctypes.POINTER(ctypes.c_ubyte)
        oracle.argtypes = [byteptr, ctypes.c_int, byteptr, ctypes.c_int, byteptr,
                           ctypes.c_int, ctypes.c_int, byteptr, ctypes.POINTER(ctypes.c_ulong)]
        oracle.restype = ctypes.c_ulong
        digest = 0
        for case in range(96):
            center = 100 + (case * 7919) % 900000
            radius = 1 + (case * 17) % 90
            pad = (0, 1, 8, 30, 100, 750)[case % 6]
            suffix = case % 9 if pad else 0
            def digits(value):
                ds = [int(c) for c in reversed(str(value))]
                return (ctypes.c_ubyte * 1100)(*ds), len(ds)
            n, nn = digits(center * 10**pad + suffix)
            lo, ln = digits((center - radius) * 10**pad + suffix)
            hi, hn = digits((center + radius) * 10**pad + suffix)
            out = (ctypes.c_ubyte * 1100)()
            shift = ctypes.c_ulong()
            length = oracle(n, nn, lo, ln, hi, hn, case % 2, out, ctypes.byref(shift))
            digest = (digest * 31 + length) % 1000000007
            digest = (digest * 31 + shift.value) % 1000000007
            for byte in out:
                digest = (digest * 31 + byte) % 1000000007
        # Exercise asymmetric binary rounding intervals, decimal carries and
        # exact inclusive endpoints independently of the symmetric panel.
        extra_checks = []
        cases = []
        for power in (2, 4, 8, 16, 24):
            pivot = 10**power
            cases.extend([
                (pivot, pivot - 1, pivot + 3, False),
                (pivot + 7, pivot + 6, pivot + 21, True),
                (pivot, pivot, pivot + 11, True),
                (pivot - 1, pivot - 19, pivot - 1, True),
            ])
        for nval, loval, hival, inclusive in cases:
            def digits_of(value):
                ds = [int(c) for c in reversed(str(value))]
                return (ctypes.c_ubyte * 1100)(*ds), len(ds)
            n, nn = digits_of(nval)
            lo, ln = digits_of(loval)
            hi, hn = digits_of(hival)
            expected = (ctypes.c_ubyte * 1100)()
            shift = ctypes.c_ulong()
            length = oracle(n, nn, lo, ln, hi, hn, int(inclusive), expected, ctypes.byref(shift))
            lines = ["{", "let mut n: [u8; 1100] = [0; 1100];",
                     "let mut lo: [u8; 1100] = [0; 1100];",
                     "let mut hi: [u8; 1100] = [0; 1100];",
                     "let mut out: [u8; 1100] = [0; 1100];",
                     "let mut expected: [u8; 1100] = [0; 1100];",
                     "let mut shift: [usize; 1] = [0; 1];"]
            for name, values in (("n", n), ("lo", lo), ("hi", hi), ("expected", expected)):
                lines.extend(f"{name}[{i}] = {v};" for i, v in enumerate(values) if v)
            flag = str(inclusive).lower()
            lines.append(f"if native_numeric::decimal_shortest_interval(&mut out, &mut shift, &n, {nn}, &lo, {ln}, &hi, {hn}, {flag}) != {length} {{ return 21; }}")
            lines.append(f"if shift[0] != {shift.value} {{ return 22; }}")
            lines.append("let mut i: usize = 0; while i < 1100 { if out[i] != expected[i] { return 23; } i = i + 1; }")
            lines.append("}")
            extra_checks.append("\n".join(lines))
        extra_checks = "\n".join(extra_checks)
        entry = f"""
fn make_digits(out: &mut [u8; 1100], value: u64, pad: usize, suffix: u64) -> usize {{
    if pad > 0 {{ out[0] = suffix as u8; }}
    let mut v = value;
    let mut i = pad;
    while v != 0 {{
        out[i] = (v % 10) as u8;
        v = v / 10;
        i = i + 1;
    }}
    i
}}
fn main() -> i32 {{
    let mut case: usize = 0;
    let mut digest: u64 = 0;
    while case < 96 {{
        let center = 100 + (case * 7919) % 900000;
        let radius = 1 + (case * 17) % 90;
        let mut pad: usize = 0;
        if case % 6 == 1 {{ pad = 1; }}
        else if case % 6 == 2 {{ pad = 8; }}
        else if case % 6 == 3 {{ pad = 30; }}
        else if case % 6 == 4 {{ pad = 100; }}
        else if case % 6 == 5 {{ pad = 750; }}
        let suffix = if pad > 0 {{ (case % 9) as u64 }} else {{ 0 }};
        let mut n: [u8; 1100] = [0; 1100];
        let mut lo: [u8; 1100] = [0; 1100];
        let mut hi: [u8; 1100] = [0; 1100];
        let nn = make_digits(&mut n, center as u64, pad, suffix);
        let ln = make_digits(&mut lo, (center - radius) as u64, pad, suffix);
        let hn = make_digits(&mut hi, (center + radius) as u64, pad, suffix);
        let mut out: [u8; 1100] = [0; 1100];
        let mut shift: [usize; 1] = [0; 1];
        let length = native_numeric::decimal_shortest_interval(&mut out, &mut shift, &n, nn, &lo, ln, &hi, hn, case % 2 == 1);
        digest = (digest * 31 + (length as u64)) % 1000000007;
        digest = (digest * 31 + (shift[0] as u64)) % 1000000007;
        let mut i: usize = 0;
        while i < 1100 {{
            digest = (digest * 31 + (out[i] as u64)) % 1000000007;
            i = i + 1;
        }}
        case = case + 1;
    }}
    if digest != {digest} {{ return 1; }}
    let mut n: [u8; 1100] = [0; 1100];
    let mut lo: [u8; 1100] = [0; 1100];
    let mut hi: [u8; 1100] = [0; 1100];
    let mut out: [u8; 1100] = [0; 1100];
    let mut fill: usize = 0;
    while fill < 1100 {{ out[fill] = 7; fill = fill + 1; }}
    let mut shift: [usize; 1] = [123; 1];
    n[0] = 5; lo[0] = 4; hi[0] = 6;
    if native_numeric::decimal_shortest_interval(&mut out, &mut shift, &n, 1, &lo, 1, &hi, 1, false) != 1 {{ return 10; }}
    if out[0] != 5 || shift[0] != 0 {{ return 11; }}
    let mut reset: usize = 0;
    while reset < 1100 {{ out[reset] = 7; reset = reset + 1; }}
    shift[0] = 123;
    if native_numeric::decimal_shortest_interval(&mut out, &mut shift, &n, 0, &lo, 1, &hi, 1, true) != 0 {{ return 2; }}
    if native_numeric::decimal_shortest_interval(&mut out, &mut shift, &n, 1100, &lo, 1, &hi, 1, true) != 0 {{ return 3; }}
    n[0] = 10;
    if native_numeric::decimal_shortest_interval(&mut out, &mut shift, &n, 1, &lo, 1, &hi, 1, true) != 0 {{ return 4; }}
    n[0] = 4;
    if native_numeric::decimal_shortest_interval(&mut out, &mut shift, &n, 1, &lo, 1, &hi, 1, false) != 0 {{ return 5; }}
    n[0] = 7;
    if native_numeric::decimal_shortest_interval(&mut out, &mut shift, &n, 1, &lo, 1, &hi, 1, true) != 0 {{ return 6; }}
    n[0] = 5; n[1] = 0;
    if native_numeric::decimal_shortest_interval(&mut out, &mut shift, &n, 2, &lo, 1, &hi, 1, true) != 0 {{ return 7; }}
    if shift[0] != 123 {{ return 8; }}
    let mut i: usize = 0;
    while i < 1100 {{ if out[i] != 7 {{ return 9; }} i = i + 1; }}
    {extra_checks}
    0
}}
"""
        program, binary = root / 'test.ub', root / 'test.elf'
        program.write_text(entry)
        program.write_text(bundle(program))
        subprocess.run([str(args.compiler.resolve()), str(program), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=120)
    print('Passed 116 pinned C interval cases and invalid-input guards')


if __name__ == '__main__':
    main()
