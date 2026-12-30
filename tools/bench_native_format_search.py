#!/usr/bin/env python3
"""Compare interval selection against the same file at a Git revision.

The baseline must use a compatible native module and compiler. Timings include
process startup and are intended for local comparison on one machine.
"""
import argparse
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import time

from build_native_modules import ROOT, MODULES, bundle


ENTRY = """fn main() -> i32 {
    let mut k: usize = 0;
    let mut sum: u64 = 0;
    while k < 512 {
        let mut n: [u8; 1100] = [0; 1100];
        let mut lo: [u8; 1100] = [0; 1100];
        let mut hi: [u8; 1100] = [0; 1100];
        let mut out: [u8; 1100] = [0; 1100];
        let mut shift: [usize; 1] = [0; 1];
        let len = 101 + (k % 8) * 125;
        n[0] = 5; lo[0] = 4; hi[0] = 6;
        let mut i: usize = 1;
        while i + 1 < len {
            let d = ((i * 7 + k) % 10) as u8;
            n[i] = d; lo[i] = d; hi[i] = d; i = i + 1;
        }
        n[i] = 1; lo[i] = 1; hi[i] = 1;
        let size = native_numeric::decimal_shortest_interval(&mut out, &mut shift, &n, len, &lo, len, &hi, len, true);
        sum = (sum + (size as u64) + (shift[0] as u64) + (out[0] as u64)) % 251;
        k = k + 1;
    }
    sum as i32
}"""

REAL_ENTRY = """fn main() -> i32 {
    let bits: [u64; 8] = [1u64, 0xfffffffffffffu64, 0x0010000000000000u64,
        0x123456789abcdefu64, 0x3ff0000000000000u64, 0x7fefffffffffffffu64,
        0x400123456789abcdu64, 0x765123456789abcdu64];
    let mut k: usize = 0;
    let mut sum: u64 = 0;
    while k < 8 {
        let mut n: [u8; 1100] = [0; 1100];
        let mut lo: [u8; 1100] = [0; 1100];
        let mut hi: [u8; 1100] = [0; 1100];
        let mut meta: [usize; 5] = [0; 5];
        native_numeric::binary64_decimal_interval(bits[k], &mut n, &mut lo, &mut hi, &mut meta);
        let mut i: usize = 0;
        while i < 128 {
            let mut out: [u8; 1100] = [0; 1100];
            let mut shift: [usize; 1] = [0; 1];
            let size = native_numeric::decimal_shortest_interval(&mut out, &mut shift, &n, meta[0], &lo, meta[1], &hi, meta[2], meta[4] != 0);
            sum = (sum + (size as u64) + (shift[0] as u64) + (out[0] as u64)) % 251;
            i = i + 1;
        }
        k = k + 1;
    }
    sum as i32
}"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--baseline', required=True, help='Git revision of the baseline file')
    parser.add_argument('--workload', choices=('narrow', 'binary64'), default='narrow')
    args = parser.parse_args()
    target = 'ubeloer_primitives/native_numeric/format_candidate.ub'
    old = subprocess.check_output(['git', '-C', str(ROOT), 'show', f'{args.baseline}:{target}'], text=True)
    new = (ROOT / target).read_text()

    # Match build_native_modules.bundle's qualification of native functions.
    all_source = '\n'.join((ROOT / f).read_text() for f in MODULES['native_numeric'])
    names = re.findall(r'\bfn\s+(\w+)\s*\(', all_source)
    pattern = r'(?<![\w:])(?<!fn )\b(' + '|'.join(map(re.escape, names)) + r')(?=\s*\()'

    def qualify(source):
        return re.sub(pattern, lambda match: 'native_numeric::' + match.group(1), source)

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        entry = directory / 'entry.ub'
        entry.write_text(ENTRY if args.workload == 'narrow' else REAL_ENTRY)
        source = bundle(entry)
        if source.count(qualify(new)) != 1:
            raise SystemExit('Cannot locate the bundled interval source')
        for label, content in [('base', source.replace(qualify(new), qualify(old))), ('new', source)]:
            path = directory / (label + '.ub')
            path.write_text(content)
            subprocess.run([str(args.compiler.resolve()), str(path), str(directory / label)], check=True)
            (directory / label).chmod(0o700)

        results = {label: [] for label in ('base', 'new')}
        checksums = set()
        for i in range(5):
            for label in (('base', 'new') if i % 2 == 0 else ('new', 'base')):
                start = time.perf_counter()
                process = subprocess.run([str(directory / label)])
                results[label].append(time.perf_counter() - start)
                if process.returncode < 0:
                    raise SystemExit(f'{label} terminated by signal {-process.returncode}')
                checksums.add(process.returncode)
        if len(checksums) != 1:
            raise SystemExit(f'Checksum mismatch: {checksums}')
        print('checksum', next(iter(checksums)))
        print('seconds', results)
        print('median seconds', {label: statistics.median(times) for label, times in results.items()})


if __name__ == '__main__':
    main()
