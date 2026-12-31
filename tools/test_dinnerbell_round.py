#!/usr/bin/env python3
"""Differential check of the fixed DinnerBell CPU preset using a Python oracle."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from build_native_modules import bundle

ROOT = Path(__file__).resolve().parents[1]


def oracle(bits, index, layer):
    trunc, frac = bits >> 16, bits & 65535
    random = (index * 0x9e3779b9) & 65535
    mode = (index + layer * 2039) & 1
    width = min(frac, 65535 - frac)
    perturb = ((512 if mode else -512) * width) >> 15
    threshold = max(0, min(65535, frac + perturb))
    return (trunc + int(random < threshold and (trunc & 0x7f80) != 0x7f80)) & 65535


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--compiler', required=True, type=Path)
    args = parser.parse_args()
    vectors = [(hi << 16 | lo, i, layer)
               for hi in (0, 0x8000, 0x3f80, 0xbf80, 0x7f7f, 0xff7f, 0x7f80, 0xff80, 0x7fc1)
               for lo in (0, 1, 32767, 32768, 32769, 65534, 65535)
               for i in (0, 1, 17, 65535, 0xffffffff)
               for layer in (0, 1, 2)]
    x = 123456789
    for i in range(10000):
        x = (1664525 * x + 1013904223) & 0xffffffff
        vectors.append((x, i, x >> 24))
    digest = 0
    for bits, index, layer in vectors:
        digest = (digest * 65599 + oracle(bits, index, layer)) % 1000000007
    entry = f"""
fn main() -> i32 {{
    let mut hash: u64 = 0;
    let mut hi_i: u32 = 0;
    let mut x: u64 = 123456789;
    while hi_i < 9 {{
        let mut lo_i: u32 = 0;
        while lo_i < 7 {{
            let hi = if hi_i == 0 {{ 0u32 }} else if hi_i == 1 {{ 0x8000u32 }} else if hi_i == 2 {{ 0x3f80u32 }} else if hi_i == 3 {{ 0xbf80u32 }} else if hi_i == 4 {{ 0x7f7fu32 }} else if hi_i == 5 {{ 0xff7fu32 }} else if hi_i == 6 {{ 0x7f80u32 }} else if hi_i == 7 {{ 0xff80u32 }} else {{ 0x7fc1u32 }};
            let lo = if lo_i == 0 {{ 0u32 }} else if lo_i == 1 {{ 1u32 }} else if lo_i == 2 {{ 32767u32 }} else if lo_i == 3 {{ 32768u32 }} else if lo_i == 4 {{ 32769u32 }} else if lo_i == 5 {{ 65534u32 }} else {{ 65535u32 }};
            let mut j: u32 = 0;
            while j < 5 {{
                let idx = if j == 0 {{ 0u32 }} else if j == 1 {{ 1u32 }} else if j == 2 {{ 17u32 }} else if j == 3 {{ 65535u32 }} else {{ 0xffffffffu32 }};
                let mut layer: u32 = 0;
                while layer < 3 {{
                    let n = native_numeric::dinnerbell_default_round((hi << 16u32) | lo, idx, layer);
                    hash = (hash * 65599 + (n as u64)) % 1000000007;
                    layer = layer + 1;
                }}
                j = j + 1;
            }}
            lo_i = lo_i + 1;
        }}
        hi_i = hi_i + 1;
    }}
    let mut i: u32 = 0;
    while i < 10000 {{
        x = (1664525 * x + 1013904223) % 4294967296;
        let n = native_numeric::dinnerbell_default_round(x as u32, i, (x >> 24) as u32);
        hash = (hash * 65599 + (n as u64)) % 1000000007;
        i = i + 1;
    }}
    if hash != {digest} {{ return 1; }}
    0
}}
"""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        source, binary = root / 'test.ub', root / 'test.elf'
        source.write_text(entry)
        source.write_text(bundle(source))
        subprocess.run([str(args.compiler.resolve()), str(source), str(binary)], check=True, timeout=90)
        binary.chmod(0o700)
        subprocess.run([str(binary)], check=True, timeout=30)
    print(f'Passed {len(vectors)} default CPU rounding cases; digest {digest}')


if __name__ == '__main__':
    main()
