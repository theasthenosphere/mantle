#!/usr/bin/env python3
"""Independent host oracle for the bounded native top-k contract."""
import math
import random
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_native_modules import bundle


def oracle(values, k):
    if not 1 <= k <= 256 or len(values) == 0 or len(values) > 65536 or k > len(values):
        return None
    if any(not math.isfinite(v) for v in values):
        return None
    return sorted(range(len(values)), key=lambda i: (-values[i], i))[:k]


class TopKOracleTests(unittest.TestCase):
    def test_seeded_native_implementation_executes_contract(self):
        """Run the actual seeded native implementation on its differential corpus."""
        root = Path(__file__).resolve().parents[1]
        compiler = root / "mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
        runner = root / "tools/test_inference_topk.py"
        result = subprocess.run([sys.executable, str(runner), "--compiler", str(compiler)],
                                cwd=root, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("nonfinite rejection passed", result.stdout)

    def test_oracle_expected_ids_match_native(self):
        root = Path(__file__).resolve().parents[1]
        compiler = root / "mantle_primitives/self_compiler/bootstrap/seeds/rc2.seed"
        values = [3.0, 3.0, -2.0, 9.0, 1.0, 9.0, 0.0]
        k = 4
        expected = oracle(values, k)
        checks = "\n".join(f"if ids[{i}] != {v} {{ return 1; }}" for i, v in enumerate(expected))
        entry = "fn main() -> i32 { let mut x: Vec<f64> = Vec::new(); " + \
            " ".join(f"x.push({v});" for v in values) + \
            f" match native_inference::infer_top_k(&x, {k}) {{ Some(ids) => {{ if ids.len() != {k} {{ return 2; }} {checks} }}, None => return 3, }} 0 }}"
        with tempfile.TemporaryDirectory(prefix="mantle-topk-oracle-") as tmp:
            p = Path(tmp); src = p / "entry.ub"; unit = p / "unit.ub"; binary = p / "probe"
            src.write_text(entry); unit.write_text(bundle(src))
            subprocess.run([str(compiler), str(unit), str(binary)], check=True, timeout=120)
            binary.chmod(0o700)
            subprocess.run([str(binary)], check=True, timeout=120)

    def test_random_and_tie_boundaries(self):
        rng = random.Random(5901)
        for n in (1, 2, 17, 256, 257, 1024):
            values = [float(rng.randrange(-8, 9)) for _ in range(n)]
            for k in sorted({1, min(3, n), min(16, n), min(256, n)}):
                result = oracle(values, k)
                self.assertEqual(len(result), k)
                self.assertEqual(result, sorted(result, key=lambda i: (-values[i], i)))
        tied = [0.0, -0.0, 0.0, -1.0, 1.0]
        self.assertEqual(oracle(tied, 3), [4, 0, 1])

    def test_rejection_boundaries(self):
        self.assertIsNone(oracle([], 1))
        self.assertIsNone(oracle([1.0], 0))
        self.assertIsNone(oracle([1.0], 2))
        self.assertIsNone(oracle([1.0] * 256, 257))
        self.assertIsNone(oracle([float("nan"), 1.0], 1))
        self.assertIsNone(oracle([float("inf"), 1.0], 1))
        self.assertIsNone(oracle([1.0] * 65537, 1))


if __name__ == "__main__":
    unittest.main()
