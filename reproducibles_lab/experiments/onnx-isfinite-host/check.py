#!/usr/bin/env python3
import math
import struct
import subprocess
import sys


def check(output):
    rows = output.splitlines()
    if len(rows) != 48:
        raise ValueError("expected 48 rows")
    special = (0, 0x80000000, 0x7f800000, 0xff800000, 0x7fc00001,
               0x7f800001, 1, 0x7f7fffff)
    for index, row in enumerate(rows):
        k, mode = divmod(index, 3)
        expected_bits = special[k] if k < 8 else (k * 2654435761) % (1 << 32)
        bits, actual_mode, actual = map(int, row.split())
        if (bits, actual_mode) != (expected_bits, mode):
            raise ValueError(f"unexpected input at row {index}")
        x = struct.unpack('<f', struct.pack('<I', bits))[0]
        expected = (math.isfinite(x), not math.isinf(x), not math.isnan(x))[mode]
        if actual != expected:
            raise ValueError(f"classification mismatch at row {index}")
    return len(rows)


if __name__ == '__main__':
    print(check(subprocess.check_output([sys.argv[1]], text=True)))
