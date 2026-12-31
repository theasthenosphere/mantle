#!/usr/bin/env python3
"""Check independent runtime records against a separate matrix oracle."""
import hashlib
import itertools
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_record_classifier_guest import SOURCE, CASES, check_evidence, oracle
from tools.probe_mantleos_process_start_guest import validate_input


def reference_record(values):
    weights = ((2, -1, 0, 0), (0, 1, 2, 0), (0, 0, -1, 1))
    hidden = [max(0, sum(w * x for w, x in zip(row, values))) for row in weights]
    outputs = ((3, 0, 1), (1, 2, 0), (0, 1, 4))
    scores = [sum(w * x for w, x in zip(row, hidden)) for row in outputs]
    winner = max(range(3), key=lambda i: (scores[i], -i))
    return (40 + winner) | sum(score << (8 * (i + 1)) for i, score in enumerate(scores))


def reference(encoded):
    values = [ord(c) - ord("3") for c in encoded]
    records = [reference_record(values[i:i+4]) for i in (0, 4, 8)]
    return sum(record % 256 for record in records), b"".join(
        record.to_bytes(8, "little") for record in records)


class RecordClassifierTests(unittest.TestCase):
    def test_native_independent_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "classifier"
            subprocess.run(["clang", "-nostdlib", "-static", "-Wl,--build-id=none,-e,_start",
                            str(SOURCE), "-o", str(binary)], check=True, timeout=30)
            validate_input(binary.read_bytes())
            samples = set(CASES[:5])
            for pos in range(3):
                for values in itertools.product("0123456", repeat=4):
                    records = ["0123", "6543", "3456"]
                    records[pos] = "".join(values)
                    samples.add("".join(records))
            rng = random.Random(4001)
            samples.update("".join(rng.choice("0123456") for _ in range(12)) for _ in range(100))
            for encoded in sorted(samples):
                expected, payload = reference(encoded)
                self.assertEqual(oracle(encoded), (expected, payload))
                result = subprocess.run([str(binary), encoded], capture_output=True, timeout=5)
                if (result.returncode, result.stdout, result.stderr) != (expected, payload, b""):
                    self.fail(f"{encoded}: exit={result.returncode}, stdout={result.stdout.hex()}")
            for args in ((), ("",), ("33333333333",), ("3333333333333",),
                         ("333333733333",), ("-33333333333",), ("333333333333", "0")):
                if len(args) == 1:
                    self.assertEqual(oracle(args[0]), (9, b""))
                result = subprocess.run([str(binary), *args], capture_output=True, timeout=5)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (9, b"", b""))

    def test_evidence_rejects_wrong_payload_or_provenance(self):
        args = ("fixture", CASES[0])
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
