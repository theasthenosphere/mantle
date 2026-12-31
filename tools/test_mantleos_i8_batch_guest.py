#!/usr/bin/env python3
"""Check batch fixture semantics and strict guest evidence attribution."""
import hashlib
from pathlib import Path
import struct
import random
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
from tools.i8_batch_fat_oracle import SKIPPED, encode_batch, evaluate, model_result
from tools.i8_variable_network_oracle import encode_variable, oracle
from tools.probe_mantleos_i8_batch_guest import attributable_payload, cases, finalize_serial_evidence


class BatchGuestTests(unittest.TestCase):
    def test_wire_and_all_or_nothing(self):
        model = encode_variable([(0, 0, 0, 0, 0)], [(0, 7), (0, -2)])
        trusted = hashlib.sha256(model).digest()
        result = oracle(0, model)
        self.assertNotEqual(result, 255)
        for count in range(1, 5):
            batch = encode_batch([0] * count)
            self.assertEqual(batch, bytes([count]) + bytes(count * 4))
            self.assertEqual(evaluate(model, trusted, batch),
                             (len(model), 1, len(batch), 0, count,
                              *([result] * count), *([0] * (4-count))))
        rejected = (len(model), 1, 17, 1, 0, 0, 0, 0, 0)
        self.assertEqual(evaluate(model, trusted, encode_batch([0, 0, 0, 16])), rejected)
        for batch, status in ((b"", 0), (b"\x00", 1), (b"\x05" + bytes(16), 17),
                              (b"\x04" + bytes(8), 9), (bytes(18), (-27) & 0xffffffff),
                              (None, (-2) & 0xffffffff)):
            self.assertEqual(evaluate(model, trusted, batch),
                             (len(model), 1, status, 1, 0, 0, 0, 0, 0))
        with self.assertRaises(ValueError):
            encode_batch([])
        with self.assertRaises(ValueError):
            encode_batch([0] * 5)
        with self.assertRaises(ValueError):
            encode_batch([1 << 32])

    def test_model_oracle_matches_independent_reference(self):
        rng = random.Random(5601)
        for h in range(1, 4):
            for o in range(1, 4):
                for _ in range(24):
                    hidden = [tuple(rng.randrange(-128, 128) for _ in range(5)) for _ in range(h)]
                    output = [tuple(rng.randrange(-128, 128) for _ in range(h+1)) for _ in range(o)]
                    model = encode_variable(hidden, output)
                    features = int.from_bytes(bytes(rng.randrange(-15, 16) & 255 for _ in range(4)), "little")
                    self.assertEqual(model_result(features, model), oracle(features, model))
                    self.assertEqual(model_result(features, model[:-1]), 255)
                    self.assertEqual(model_result(16, model), 255)

    def test_authentication_and_model_fail_closed(self):
        data = cases()
        outputs = [evaluate(*case) for case in data]
        self.assertEqual([r[3] for r in outputs], [0, 0, 0, 1, 1, 1, 1, 1, 2, 2, 1, 2])
        self.assertEqual([r[4] for r in outputs[:3]], [4, 1, 2])
        self.assertTrue(all(r[4:] == (0, 0, 0, 0, 0) for r in outputs[3:]))
        self.assertEqual(outputs[8][1:3], (0, SKIPPED))
        self.assertEqual(outputs[9][1:3], (0, SKIPPED))
        self.assertEqual(outputs[10][1], 1)
        self.assertEqual(outputs[11][0], (-2) & 0xffffffff)

    def test_post_shutdown_serial_rejects_late_fault_or_missing_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            serial = Path(tmp) / "serial.log"
            serial.write_bytes(b"SP E=04000030 X=0000002A K=1\nRDY>\n")
            report = {"passed": True}
            finalize_serial_evidence(report, serial)
            self.assertTrue(report["passed"])
            # A fault can arrive between the live check and QEMU shutdown.
            with serial.open("ab") as f:
                f.write(b"F V=0E")
            finalize_serial_evidence(report, serial)
            self.assertFalse(report["passed"])
            self.assertIn("complete guest serial", report["error"])
            serial.unlink()
            report = {"passed": True}
            finalize_serial_evidence(report, serial)
            self.assertFalse(report["passed"])

    def test_evidence_requires_exact_payload_and_exit(self):
        expected = (34, 1, 17, 0, 4, 100, 200, 300, 400)
        payload = struct.pack("<9Q", *expected)
        entry = 0x4000030
        launch = b"\n> run g0.elf\n"
        exit_line = f"SP E={entry:08X} X=0000002A K=1\n".encode()
        good = launch + b".!" + payload + b"." + exit_line + b"RDY>"
        check = lambda tail: attributable_payload(tail, "g0.elf", entry, expected)
        self.assertEqual(check(good), payload)
        for bad in (payload + exit_line, good + exit_line, good + b"F V=0",
                    good.replace(payload, payload[:-1]), good.replace(b"0000002A", b"0000002B"),
                    good.replace(launch, b"\n> run g1.elf\n")):
            self.assertIsNone(check(bad))


if __name__ == "__main__":
    unittest.main()
