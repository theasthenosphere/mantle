#!/usr/bin/env python3
"""Check ensemble arithmetic, authentication, and guest evidence."""
import hashlib
from pathlib import Path
import random
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
from tools.i8_ensemble_oracle import combine, evaluate_ensemble, OUTPUT_WORDS
from tools.i8_batch16_oracle import encode_batch16
from tools.i8_variable_network_oracle import encode_variable, oracle
from tools.probe_mantleos_i8_ensemble_guest import attributable_payload, cases


def packed(scores, outputs):
    winner = max(range(outputs), key=lambda i: (scores[i], -i))
    return winner + sum((s+16384) << (2+15*i) for i, s in enumerate(scores))


class EnsembleTests(unittest.TestCase):
    def test_score_arithmetic_and_rounding(self):
        rng = random.Random(57)
        edges = [(-16384, 16383, 0), (-1, 0, 1), (0, 0, 0), (16383, 16383, 16383)]
        scores = edges + [tuple(rng.randrange(-16384, 16384) for _ in range(3)) for _ in range(512)]
        for outputs in range(1, 4):
            for a, b in zip(scores, reversed(scores)):
                # Inactive outputs in a model have zero score.
                a = tuple(a[i] if i < outputs else 0 for i in range(3))
                b = tuple(b[i] if i < outputs else 0 for i in range(3))
                left, right = packed(a, outputs), packed(b, outputs)
                expected = tuple((a[i]+b[i])//2 for i in range(3))
                self.assertEqual(combine(left, right, outputs), packed(expected, outputs))
                self.assertEqual(combine(right, left, outputs), packed(expected, outputs))
                self.assertEqual(combine(left, left, outputs), left)
        self.assertEqual(combine(255, 0, 1), 255)
        self.assertEqual(combine(0, 0, 0), 255)

    def test_distinct_shapes_and_single_model_identity(self):
        data = cases()
        results = [evaluate_ensemble(*case) for case in data]
        self.assertEqual(OUTPUT_WORDS, 23)
        self.assertEqual(results[0][:7], (34, 1, 26, 1, 65, 0, 16))
        self.assertEqual(results[0][7:], results[1][7:])
        model, _, _, _, batch = data[2]
        features = struct.unpack_from("<5I", batch, 1)
        self.assertEqual(results[2][7:12], tuple(oracle(x, model) for x in features))
        self.assertEqual(results[2][12:], (0,) * 11)
        self.assertEqual(results[3][5:7], (0, 1))
        self.assertEqual(results[4][4:7], (0xffffffff, 1, 0))
        self.assertEqual(results[5][1:7], (1, 26, 0, 0xffffffff, 2, 0))
        self.assertEqual(results[6][1:7], (0, 0xffffffff, 2, 0xffffffff, 2, 0))
        self.assertEqual(results[7][2], (-2) & 0xffffffff)
        for index in range(4, len(results)):
            self.assertFalse(any(results[index][6:]))

    def test_authenticated_malformed_and_invalid_input(self):
        a = encode_variable([(0, 0, 0, 0, 0)], [(0, 0), (0, 0)])
        trust = hashlib.sha256(a).digest()
        bad = a[:-1] + bytes([a[-1] ^ 1])
        bad_trust = hashlib.sha256(bad).digest()
        self.assertEqual(evaluate_ensemble(a, trust, bad, bad_trust, encode_batch16([0]))[5:7], (1, 0))
        self.assertEqual(evaluate_ensemble(a, trust, a, trust, encode_batch16([0, 16]))[5:7], (1, 0))
        self.assertEqual(evaluate_ensemble(a, trust, a, trust, bytes(66))[4], (-27) & 0xffffffff)

    def test_evidence_rejects_partial_or_misattributed_output(self):
        expected = (34, 1, 29, 1, 65, 0, 16, *range(16))
        payload = struct.pack("<23Q", *expected)
        entry = 0x4000030
        launch = b"\n> run g0.elf\n"
        exit_line = f"SP E={entry:08X} X=0000002A K=1\n".encode()
        good = launch + b".!" + payload + b"." + exit_line + b"RDY>"
        check = lambda tail: attributable_payload(tail, "g0.elf", entry, expected)
        self.assertEqual(check(good), payload)
        for bad in (payload + exit_line, good + exit_line, good + b"F V=0",
                    good.replace(payload, payload[:-8]), good.replace(b"0000002A", b"0000002B")):
            self.assertIsNone(check(bad))


if __name__ == "__main__":
    unittest.main()
