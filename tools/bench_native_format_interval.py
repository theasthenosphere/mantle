#!/usr/bin/env python3
"""Compare interval construction against the same file at a Git revision.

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
    let cases: [u64; 8] = [1u64, 0xfffffffffffffu64, 0x0010000000000000u64,
        0x123456789abcdefu64, 0x3ff0000000000000u64, 0x7fefffffffffffffu64,
        0x400123456789abcdu64, 0x765123456789abcdu64];
    let mut k: usize = 0;
    let mut sum: u64 = 0;
    while k < 128 {
        let mut a: [u8; 1100] = [0; 1100];
        let mut b: [u8; 1100] = [0; 1100];
        let mut c: [u8; 1100] = [0; 1100];
        let mut m: [usize; 5] = [0; 5];
        let ok = native_numeric::binary64_decimal_interval(cases[k % 8], &mut a, &mut b, &mut c, &mut m);
        sum = (sum + (ok as u64) + (m[0] as u64) + (m[3] as u64) + (a[0] as u64)) % 251;
        k = k + 1;
    }
    sum as i32
}
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', type=Path, required=True)
    parser.add_argument('--baseline', required=True, help='Git revision of the baseline file')
    args = parser.parse_args()
    target = 'ubeloer_primitives/native_numeric/format_binary_interval.ub'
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
        entry.write_text(ENTRY)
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
