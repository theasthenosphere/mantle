#!/usr/bin/env python3
"""Check compiled lag-one terms against a pairwise-difference oracle."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.build_mantleos_pinned_kernel import COMPILER_SHA256
from tools.probe_mantleos_signal_lag_guest import SOURCE, SEED, CASES, oracle


def reference(values):
    if len(values) != 4 or any(type(v) is not int or not -3 <= v <= 3 for v in values):
        return 255
    x, y = values[:3], values[1:]
    pairs = tuple(itertools.combinations(range(3), 2))
    n = sum((x[i]-x[j])*(y[i]-y[j]) for i, j in pairs)
    vx = sum((x[i]-x[j])**2 for i, j in pairs)
    vy = sum((y[i]-y[j])**2 for i, j in pairs)
    fields = (n+72, vx, vy, vx*vy, int(vx == 0 or vy == 0))
    return sum(value << shift for value, shift in zip(fields, (0, 8, 16, 24, 37)))


class LagTests(unittest.TestCase):
    def test_oracle(self):
        for values in itertools.product(range(-3, 4), repeat=4):
            self.assertEqual(oracle(values), reference(values))
        for values in CASES:
            self.assertEqual(oracle(values), reference(values))
        for values in ((True, 0, 0, 0), (0, 0, 0), (4, 0, 0, 0)):
            self.assertEqual(oracle(values), 255)

    def test_native_exhaustive(self):
        self.assertEqual(hashlib.sha256(SEED.read_bytes()).hexdigest(), COMPILER_SHA256)
        harness = """
fn main() -> i32 {
    let mut a: i64 = -3;
    while a <= 3 {
        let mut b: i64 = -3;
        while b <= 3 {
            let mut c: i64 = -3;
            while c <= 3 {
                let mut d: i64 = -3;
                while d <= 3 {
                    println!("{}", signal_lag4(a, b, c, d));
                    d = d + 1;
                }
                c = c + 1;
            }
            b = b + 1;
        }
        a = a + 1;
    }
    println!("{}", signal_lag4(-4, 0, 0, 0));
    println!("{}", signal_lag4(0, 4, 0, 0));
    println!("{}", signal_lag4(0, 0, -4, 0));
    println!("{}", signal_lag4(0, 0, 0, 4));
    0
}
"""
        with tempfile.TemporaryDirectory() as tmp:
            source, binary = Path(tmp) / "test.ub", Path(tmp) / "test.elf"
            source.write_text(SOURCE.read_text().split("fn main()")[0] + harness)
            subprocess.run([str(SEED), str(source), str(binary)], check=True, timeout=120)
            binary.chmod(0o700)
            result = subprocess.run([str(binary)], check=True, capture_output=True, timeout=120)
            actual = list(map(int, result.stdout.splitlines()))
            expected = [reference(v) for v in itertools.product(range(-3, 4), repeat=4)] + [255]*4
            self.assertEqual(actual, expected)


if __name__ == "__main__":
    unittest.main()
