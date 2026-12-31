import math, struct, subprocess, sys
rows = subprocess.check_output([sys.argv[1]], text=True).splitlines()
assert len(rows) == 48
for row in rows:
    bits, mode, actual = map(int, row.split())
    x = struct.unpack('<f', struct.pack('<I', bits))[0]
    expected = [math.isfinite(x), not math.isinf(x), not math.isnan(x)][mode]
    assert actual == expected, (bits, mode, actual, expected)
print('48 scalar classifications match Python IEEE oracle')
