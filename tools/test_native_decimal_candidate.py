#!/usr/bin/env python3
"""Compare Mantle candidate selection with the verbatim pinned C block."""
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
    source_text = SOURCE.read_text()
    if hashlib.sha256(SOURCE.read_bytes()).hexdigest() != SHA256:
        raise SystemExit('C formatter source changed; review the port and update its provenance')
    start = source_text.index('    big q;\n    big_shift10(&q, &N, t);')
    end = source_text.index('    while (q.n > 1 && q.d[0] == 0)', start)
    block = source_text[start:end]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        wrapper, lib = root / 'oracle.c', root / 'oracle.so'
        wrapper.write_text(f'''#include "{SOURCE}"
int oracle(const unsigned char *nd, int nn, const unsigned char *ld, int ln,
           const unsigned char *hd, int hn, int t, unsigned char *out) {{
    big N = {{0}}, qlo = {{0}}, qhi = {{0}};
    N.n = nn; qlo.n = ln; qhi.n = hn;
    for (int i = 0; i < nn; i++) N.d[i] = nd[i];
    for (int i = 0; i < ln; i++) qlo.d[i] = ld[i];
    for (int i = 0; i < hn; i++) qhi.d[i] = hd[i];
{block}
    for (int i = 0; i < NDIG; i++) out[i] = q.d[i];
    return q.n;
}}
''')
        subprocess.run(['cc', '-O2', '-shared', '-fPIC', '-fno-builtin', str(wrapper), '-o', str(lib)], check=True)
        oracle = ctypes.CDLL(str(lib)).oracle
        ptr = ctypes.POINTER(ctypes.c_ubyte)
        oracle.argtypes = [ptr, ctypes.c_int, ptr, ctypes.c_int, ptr, ctypes.c_int, ctypes.c_int, ptr]
        oracle.restype = ctypes.c_int
        digest = 0
        for case in range(640):
            kind = case % 8
            n, lo, hi = [(ctypes.c_ubyte * 1100)() for _ in range(3)]
            nn, ln, hn, t = 2, 1, 1, 1
            n[0], n[1], lo[0], hi[0] = 5, 2, 1, 9
            if kind == 0:
                n[0], n[1], lo[0] = 0, 1, 2
            elif kind == 1:
                n[0], n[1], lo[0], t = 9, 9, 2, 0
            elif kind == 3:
                n[0] = 4
            elif kind == 4:
                hi[0] = 2
            elif kind == 5:
                n[0], n[1], t = 5, 0, 0
            elif kind == 6:
                nn = hn = 1099
                t = 1000
                for i in range(nn):
                    n[i] = (i * 13 + case) % 10
                    hi[i] = 9
                n[nn - 1] = 7
            elif kind == 7:
                lo[0], hi[0], t = 0, 1, 100
            if case >= 128:
                nn = 1 + (case * 7) % 19
                ln = 1 + case % 3
                hn = ln + 1
                t = case % 23
                for i in range(nn):
                    n[i] = (i * 13 + case * 7) % 10
                for i in range(ln):
                    lo[i] = (i * 3 + case) % 10
                for i in range(hn):
                    hi[i] = (i * 7 + case * 3) % 10
            out = (ctypes.c_ubyte * 1100)(*([165] * 1100))
            length = oracle(n, nn, lo, ln, hi, hn, t, out)
            digest = (digest * 31 + length) % 1000000007
            for byte in out:
                digest = (digest * 31 + byte) % 1000000007
        entry = f"""
fn main() -> i32 {{
    let mut case: usize = 0;
    let mut digest: u64 = 0;
    while case < 640 {{
        let kind = case % 8;
        let mut n: [u8; 1100] = [0; 1100];
        let mut lo: [u8; 1100] = [0; 1100];
        let mut hi: [u8; 1100] = [0; 1100];
        let mut out: [u8; 1100] = [0; 1100];
        let mut nn: usize = 2;
        let ln: usize = 1;
        let mut hn: usize = 1;
        let mut t: usize = 1;
        n[0] = 5; n[1] = 2; lo[0] = 1; hi[0] = 9;
        let mut i: usize = 0;
        while i < 1100 {{ out[i] = 165; i = i + 1; }}
        if kind == 0 {{ n[0] = 0; n[1] = 1; lo[0] = 2; }}
        else if kind == 1 {{ n[0] = 9; n[1] = 9; lo[0] = 2; t = 0; }}
        else if kind == 3 {{ n[0] = 4; }}
        else if kind == 4 {{ hi[0] = 2; }}
        else if kind == 5 {{ n[0] = 5; n[1] = 0; t = 0; }}
        else if kind == 6 {{
            nn = 1099; hn = 1099; t = 1000;
            i = 0;
            while i < nn {{ n[i] = ((i * 13 + case) % 10) as u8; hi[i] = 9; i = i + 1; }}
            n[nn - 1] = 7;
        }} else if kind == 7 {{ lo[0] = 0; hi[0] = 1; t = 100; }}
        if case >= 128 {{
            nn = 1 + (case * 7) % 19;
            let new_ln = 1 + case % 3;
            hn = new_ln + 1;
            t = case % 23;
            i = 0;
            while i < nn {{ n[i] = ((i * 13 + case * 7) % 10) as u8; i = i + 1; }}
            i = 0;
            while i < new_ln {{ lo[i] = ((i * 3 + case) % 10) as u8; i = i + 1; }}
            i = 0;
            while i < hn {{ hi[i] = ((i * 7 + case * 3) % 10) as u8; i = i + 1; }}
            let len = native_numeric::decimal_choose_candidate(&mut out, &n, nn, &lo, new_ln, &hi, hn, t);
            digest = (digest * 31 + (len as u64)) % 1000000007;
        }} else {{
        let len = native_numeric::decimal_choose_candidate(&mut out, &n, nn, &lo, ln, &hi, hn, t);
        digest = (digest * 31 + (len as u64)) % 1000000007;
        }}
        i = 0;
        while i < 1100 {{ digest = (digest * 31 + (out[i] as u64)) % 1000000007; i = i + 1; }}
        case = case + 1;
    }}
    if digest != {digest} {{ return 1; }}
    let mut a: [u8; 1100] = [0; 1100];
    let mut out: [u8; 1100] = [0; 1100];
    let mut i: usize = 0;
    while i < 1100 {{ out[i] = 7; i = i + 1; }}
    if native_numeric::decimal_choose_candidate(&mut out, &a, 0, &a, 1, &a, 1, 0) != 0 {{ return 2; }}
    if native_numeric::decimal_choose_candidate(&mut out, &a, 1100, &a, 1, &a, 1, 0) != 0 {{ return 3; }}
    if native_numeric::decimal_choose_candidate(&mut out, &a, 1, &a, 1, &a, 1, 1101) != 0 {{ return 4; }}
    a[0] = 10;
    if native_numeric::decimal_choose_candidate(&mut out, &a, 1, &a, 1, &a, 1, 0) != 0 {{ return 5; }}
    a[0] = 1;
    let zero: [u8; 1100] = [0; 1100];
    if native_numeric::decimal_choose_candidate(&mut out, &a, 1, &a, 1, &zero, 1, 0) != 0 {{ return 6; }}
    i = 0;
    while i < 1100 {{ if out[i] != 7 {{ return 7; }} i = i + 1; }}
    0
}}
"""
        source, binary = root / 'test.ub', root / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=120)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=60)
    print('Passed 640 C candidate selection cases and non-mutating guards')


if __name__ == '__main__':
    main()
