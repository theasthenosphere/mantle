#!/usr/bin/env python3
"""Check the argv classifier against an independent matrix oracle."""
import hashlib
import itertools
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_batch_classifier_guest import SOURCE, CASES, check_evidence, oracle
from tools.probe_mantleos_process_start_guest import validate_input


def reference_record(values):
    weights = ((2, -1, 0, 0), (0, 1, 2, 0), (0, 0, -1, 1))
    hidden = [max(0, sum(w * x for w, x in zip(row, values))) for row in weights]
    outputs = ((3, 0, 1), (1, 2, 0), (0, 1, 4))
    scores = [sum(w * x for w, x in zip(row, hidden)) for row in outputs]
    winner = max(range(3), key=lambda i: (scores[i], -i))
    packed = (40 + winner) | sum(score << (8 * (i + 1)) for i, score in enumerate(scores))
    return packed


def reference(values):
    a, b, c, d = values
    views = (values, (b, c, d, a), (-a, -b, -c, -d))
    records = [reference_record(view) for view in views]
    return sum(record & 255 for record in records), b"".join(
        record.to_bytes(8, "little") for record in records)


class ArgvClassifierTests(unittest.TestCase):
    def test_native_process_exhaustive(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "classifier"
            subprocess.run(["clang", "-nostdlib", "-static", "-Wl,--build-id=none,-e,_start",
                            str(SOURCE), "-o", str(binary)], check=True, timeout=30)
            validate_input(binary.read_bytes())
            for values in itertools.product(range(-3, 4), repeat=4):
                args = tuple(map(str, values))
                expected, payload = reference(values)
                self.assertEqual(oracle(args), (expected, payload))
                result = subprocess.run([str(binary), *args], capture_output=True, timeout=5)
                if result.returncode != expected & 255 or result.stdout != payload or result.stderr:
                    self.fail(f"{args}: exit={result.returncode}, stdout={result.stdout.hex()}")
            for args in (*CASES[5:], ("", "0", "0", "0"), ("+1", "0", "0", "0"),
                         (" 1", "0", "0", "0"), ("1", "2", "3", "0", "1")):
                expected, payload = oracle(args)
                self.assertEqual((expected, payload), (9, b""))
                result = subprocess.run([str(binary), *args], capture_output=True, timeout=5)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (9, b"", b""))

    def test_evidence_rejects_wrong_payload_or_provenance(self):
        args = ("fixture", *CASES[0])
        expected, payload = oracle(CASES[0])
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            launch = b"boot\n> spawn\n!" + payload + b"SP E="
            for name, data in (("dropped-in.bin", b"input"), ("dropped-in.elf", b"elf"),
                               ("guest.side", b"side"), ("serial.log", launch)):
                (run / name).write_bytes(data)
            def sha(name):
                return hashlib.sha256((run / name).read_bytes()).hexdigest()
            guest = dict(passed=True, entry_ok=True, kernel_resumed=True, shell_challenge_ok=True,
                         faults=0, observed_exit=expected, kernel_sha256="kernel", output_observed=True,
                         expected_output_hex=payload.hex(), serial_before_offset=4,
                         dropin=dict(input_sha256=sha("dropped-in.bin"), entry="_start", process_argv=list(args)),
                         artifact_sha256=sha("dropped-in.elf"), sidecar_sha256=sha("guest.side"))
            def valid(report):
                return check_evidence(report, run, "kernel", sha("dropped-in.bin"), args, expected, payload)
            self.assertTrue(valid(guest))
            for key, value in (("passed", False), ("faults", 1), ("observed_exit", 9),
                               ("kernel_sha256", "other"), ("expected_output_hex", ""),
                               ("artifact_sha256", "other"), ("sidecar_sha256", "other")):
                self.assertFalse(valid({**guest, key: value}), key)
            self.assertFalse(valid({**guest, "dropin": {**guest["dropin"], "process_argv": ["fixture"]}}))
            (run / "serial.log").write_bytes(launch.replace(payload, payload[:-1]))
            self.assertFalse(valid(guest))


if __name__ == "__main__":
    unittest.main()
