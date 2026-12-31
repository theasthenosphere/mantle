#!/usr/bin/env python3
"""Differential checks for the standalone native formatter String adapter."""
import argparse
from pathlib import Path
import subprocess
import tempfile
from build_native_modules import ROOT, bundle

ADAPTER = ROOT / 'ubeloer_primitives/native_numeric/format_runtime_adapter.ub'

def main():
    p = argparse.ArgumentParser(); p.add_argument('--compiler', required=True, type=Path)
    a = p.parse_args()
    adapter = ADAPTER.read_text()
    entry = adapter.replace('format_binary64_decimal(bits, &mut payload)',
                            'native_numeric::format_binary64_decimal(bits, &mut payload)')
    entry += r'''
fn main() -> i32 {
    let bits: [u64; 7] = [0, 0x8000000000000000u64, 1,
        0x7fefffffffffffffu64, 0x7ff0000000000000u64,
        0xfff0000000000000u64, 0x7ff8000000000001u64];
    let expected: [[u8; 5]; 7] = [[48,0,0,0,0],[45,48,0,0,0],[48,46,0,0,0],
        [49,55,57,55,0],[105,110,102,0,0],[45,105,110,102,0],[78,97,78,0,0]];
    let mut k: usize = 0;
    while k < 7 {
        let mut out: [u8; 1414] = [165; 1414];
        let n = format_binary64_runtime(bits[k], &mut out, 1414);
        if n == 0 || out[4+n] != 0 { return 1; }
        let mut i: usize = 0;
        while i < 5 { if out[4+i] != expected[k][i] { return 2; } i = i + 1; }
        i = 5 + n; while i < 1414 { if out[i] != 165 { return 3; } i = i + 1; }
        k = k + 1;
    }
    let mut untouched: [u8; 1414] = [7; 1414];
    if format_binary64_runtime(0, &mut untouched, 1413) != 0 { return 4; }
    let mut i: usize = 0; while i < 1414 { if untouched[i] != 7 { return 5; } i = i + 1; }
    0
}
'''
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / 'test.ub'; out = Path(td) / 'test.elf'
        raw = Path(td) / 'raw.ub'; raw.write_text(entry)
        src.write_text(bundle(raw))
        subprocess.run([str(a.compiler.resolve()), str(src), str(out)], check=True, timeout=120)
        out.chmod(0o700); subprocess.run([str(out)], check=True, timeout=60)
    print('Passed 7 pinned-format adapter cases plus capacity/no-mutation guard')

if __name__ == '__main__': main()
