#!/usr/bin/env python3
"""Check the compiled causal smoother against independent decimal arithmetic."""
from decimal import Decimal
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.build_mantleos_pinned_kernel import COMPILER_SHA256
from tools.probe_mantleos_signal_smoothing_guest import SOURCE, SEED, CASES, oracle


def reference(values):
    if len(values) != 4 or any(type(v) is not int or not -3 <= v <= 3 for v in values):
        return 255
    states = []
    for v in values:
        states.append(Decimal(v) if not states else (3*states[-1] + v)/4)
    fields = [int(s*64 + 192) for s in states]
    crossings = sum((a > 0) != (b > 0) for a, b in zip(states, states[1:]))
    return sum(v << (9*i) for i, v in enumerate(fields)) + (crossings << 36)


class SmoothingTests(unittest.TestCase):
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
                    println!("{}", signal_smoothing4(a, b, c, d));
                    d = d + 1;
                }
                c = c + 1;
            }
            b = b + 1;
        }
        a = a + 1;
    }
    println!("{}", signal_smoothing4(-4, 0, 0, 0));
    println!("{}", signal_smoothing4(0, 4, 0, 0));
    println!("{}", signal_smoothing4(0, 0, -4, 0));
    println!("{}", signal_smoothing4(0, 0, 0, 4));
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
