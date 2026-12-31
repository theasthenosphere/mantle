#!/usr/bin/env python3
"""Compile and verify the host scalar classification adaptation."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
from check import check


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('mantle', 'work', 'receipt'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    root = args.mantle.resolve()
    seed = root / 'ubeloer_primitives/self_compiler/bootstrap/seeds/rc2.seed'
    if hashlib.sha256(seed.read_bytes()).hexdigest() != '8496df30c6aee917f71a17cd4ddb761a73620c23d771c4fb118b001c862b0299':
        raise ValueError('unexpected seed')
    source = Path(__file__).resolve().with_name('finite.sigil')
    with tempfile.TemporaryDirectory(dir=args.work) as td:
        binary = Path(td) / 'finite'
        subprocess.run(['python3', str(root/'tools/anvil_compile.py'), str(source),
                        '-o', str(binary), '--compiler', str(seed)], check=True, timeout=120)
        result = subprocess.run([str(binary)], capture_output=True, text=True, check=True, timeout=120)
        checks = check(result.stdout)
        bad = result.stdout.replace('0 0 1', '0 0 0', 1)
        if bad == result.stdout:
            raise ValueError('missing corruption target')
        try:
            check(bad)
        except ValueError:
            pass
        else:
            raise ValueError('corruption was accepted')
    args.receipt.write_text(json.dumps(dict(status='pass', checks=checks,
        output_sha256=hashlib.sha256(result.stdout.encode()).hexdigest()), indent=2)+'\n')


if __name__ == '__main__':
    main()
