#!/usr/bin/env python3
"""Check bounded integer normalization with a matrix oracle and native Sigil."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.build_mantleos_pinned_kernel import COMPILER_SHA256
from tools.probe_mantleos_distribution_guest import CASES, SEED, SOURCE, check_evidence, oracle


def reference(values):
    weights = ((2, -1, 0, 0), (0, 1, 2, 0), (0, 0, -1, 1))
    hidden = [max(0, sum(w * x for w, x in zip(row, values))) for row in weights]
    outputs = ((3, 0, 1), (1, 2, 0), (0, 1, 4))
    scores = [1 + sum(w * x for w, x in zip(row, hidden)) for row in outputs]
    parts = [(100 * score) // sum(scores) for score in scores[:2]]
    parts.append(100 - sum(parts))
    return sum(p << (8 * i) for i, p in enumerate(parts))


class DistributionTests(unittest.TestCase):
    def test_evidence_rejects_missing_or_mismatched_result(self):
        expected = oracle(CASES[0])
        payload = expected.to_bytes(8, "little")
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            launch = b"boot\n> spawn\n!" + payload
            for name, data in (("dropped-in.bin", b"input"), ("dropped-in.elf", b"elf"),
                               ("guest.side", b"side"), ("serial.log", launch + b"SP E=")):
                (run / name).write_bytes(data)
            sha = lambda name: hashlib.sha256((run / name).read_bytes()).hexdigest()
            guest = dict(passed=True, entry_ok=True, kernel_resumed=True, shell_challenge_ok=True,
                         faults=0, observed_exit=expected, kernel_sha256="kernel", output_observed=True,
                         expected_output_hex=payload.hex(), serial_before_offset=4,
                         dropin=dict(input_sha256=sha("dropped-in.bin"), entry="distribution4",
                                     args=[str(v) for v in CASES[0]]),
                         artifact_sha256=sha("dropped-in.elf"), sidecar_sha256=sha("guest.side"))
            def valid(report):
                return check_evidence(report, run, "kernel", sha("dropped-in.bin"), CASES[0], expected)
            self.assertTrue(valid(guest))
            for key, value in (("passed", False), ("entry_ok", False), ("kernel_resumed", False),
                               ("shell_challenge_ok", False), ("faults", 1), ("observed_exit", 0),
                               ("output_observed", False), ("expected_output_hex", "00"),
                               ("artifact_sha256", "wrong"), ("sidecar_sha256", "wrong")):
                with self.subTest(key=key):
                    self.assertFalse(valid({**guest, key: value}))
            (run / "serial.log").write_bytes(launch[:-1] + b"SP E=")
            self.assertFalse(valid(guest))

    def test_full_domain_oracle(self):
        for values in itertools.product(range(-3, 4), repeat=4):
            packed = oracle(values)
            self.assertEqual(packed, reference(values))
            parts = [(packed >> (8 * i)) & 255 for i in range(3)]
            self.assertEqual(sum(parts), 100)
            self.assertTrue(all(0 <= p <= 100 for p in parts))
        for invalid in ((0, 0, 0), (4, 0, 0, 0), (True, 0, 0, 0)):
            with self.assertRaises(ValueError):
                oracle(invalid)

    def test_native_signed_samples(self):
        self.assertEqual(hashlib.sha256(SEED.read_bytes()).hexdigest(), COMPILER_SHA256)
        # Compare a bounded native sweep and the guest's extremal cases.
        samples = list(itertools.product(range(-1, 2), repeat=4))
        samples += list(itertools.product((-3, 3), repeat=4)) + list(CASES)
        checks = []
        for i, values in enumerate(samples):
            args = ", ".join(str(v) for v in values)
            checks.append(f"    if distribution4({args}) != {reference(values)} {{ return 1; }}")
        harness = "\nfn main() -> i32 {\n" + "\n".join(checks) + "\n    0\n}\n"
        with tempfile.TemporaryDirectory() as tmp:
            source, binary = Path(tmp) / "test.ub", Path(tmp) / "test.elf"
            source.write_text(SOURCE.read_text().split("fn main()")[0] + harness)
            subprocess.run([str(SEED), str(source), str(binary)], check=True, timeout=120)
            binary.chmod(0o700)
            subprocess.run([str(binary)], check=True, timeout=120)


if __name__ == "__main__":
    unittest.main()
