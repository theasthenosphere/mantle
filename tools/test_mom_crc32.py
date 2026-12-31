#!/usr/bin/env python3
"""Run CRC32 lifting differential tests in the standard proof gate."""
import subprocess
import sys

if __name__ == '__main__':
    raise SystemExit(subprocess.call([sys.executable, '-m', 'unittest',
        'ubeloer_primitives.self_compiler.mom.tests.test_crc32_lift']))
