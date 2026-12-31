#!/usr/bin/env python3
"""Exhaustive bounded host oracle and evidence checks for the classifier guest."""
import itertools
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.build_mantleos_pinned_kernel import COMPILER_SHA256
from tools.probe_mantleos_classifier_guest import CASES, SEED, SOURCE, check_extracted, oracle


def reference(values):
    # Independent matrix formulation with stable lowest-index tie breaking.
    weights = ((2, -1, 0, 0), (0, 1, 2, 0), (0, 0, -1, 1))
    hidden = [max(0, sum(w * x for w, x in zip(row, values))) for row in weights]
    outputs = ((3, 0, 1), (1, 2, 0), (0, 1, 4))
    scores = [sum(w * x for w, x in zip(row, hidden)) for row in outputs]
    return 40 + max(range(3), key=lambda i: (scores[i], -i))


class ClassifierTests(unittest.TestCase):
    def test_oracle_bounds_and_guest_cases(self):
        self.assertEqual([oracle(v) for v in CASES], [40, 41, 42, 40])
        for invalid in ((0, 0, 0), (0, 0, 0, 4), (0, 0, 0, True)):
            with self.assertRaises(ValueError):
                oracle(invalid)
        for v in itertools.product(range(-3, 4), repeat=4):
            self.assertEqual(oracle(v), reference(v))

    def test_native_exhaustive_signed_domain(self):
        self.assertEqual(hashlib.sha256(SEED.read_bytes()).hexdigest(), COMPILER_SHA256)
        # Pack 32 independent two-bit reference classes per word.
        classes = [reference(v) - 40 for v in itertools.product(range(-3, 4), repeat=4)]
        words = [sum(c << (2 * j) for j, c in enumerate(classes[i:i+32]))
                 for i in range(0, len(classes), 32)]
        pushes = "\n".join(f"    expected.push({w}u64);" for w in words)
        harness = """
fn main() -> i32 {
    let mut expected: Vec<u64> = Vec::new();
@PUSHES@
    let mut index: usize = 0;
    let mut a: i64 = -3;
    while a <= 3 {
        let mut b: i64 = -3;
        while b <= 3 {
            let mut c: i64 = -3;
            while c <= 3 {
                let mut d: i64 = -3;
                while d <= 3 {
                    let want: u64 = (expected[index / 32] >> ((index % 32) * 2)) & 3;
                    if classify4(a, b, c, d) != 40 + (want as i64) { return 1; }
                    index = index + 1; d = d + 1;
                }
                c = c + 1;
            }
            b = b + 1;
        }
        a = a + 1;
    }
    if index != 2401 { return 2; }
    0
}
""".replace("@PUSHES@", pushes)
        with tempfile.TemporaryDirectory() as tmp:
            source, binary = Path(tmp) / "test.ub", Path(tmp) / "test.elf"
            source.write_text(SOURCE.read_text().split("fn main()")[0] + harness)
            subprocess.run([str(SEED), str(source), str(binary)], check=True, timeout=120)
            binary.chmod(0o700)
            subprocess.run([str(binary)], check=True, timeout=120)

    def test_symbol_must_be_inside_executable_text(self):
        text = SimpleNamespace(index=1, name=".text", sh_flags=6, sh_size=32, sh_addr=100)
        fn = SimpleNamespace(st_type=2, name="classify4", st_shndx=1, st_value=104, st_size=20)
        for address, size, valid in ((104, 20, True), (99, 1, False), (131, 2, False), (104, 0, False)):
            fn.st_value, fn.st_size = address, size
            with patch("tools.probe_mantleos_classifier_guest.parse_elf64",
                       return_value=SimpleNamespace(sections=[text], symbols=[fn])):
                with patch.object(Path, "read_bytes", return_value=b""):
                    if valid:
                        check_extracted(Path("unused"))
                    else:
                        with self.assertRaises(ValueError):
                            check_extracted(Path("unused"))


if __name__ == "__main__":
    unittest.main()
