#!/usr/bin/env python3
"""Check fixed-point ensemble arithmetic, input limits and guest evidence."""
import hashlib
from pathlib import Path
import random
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
from tools.i8_ensemble_oracle import combine as equal_combine, evaluate_ensemble
from tools.i8_batch16_oracle import encode_batch16
from tools.i8_variable_network_oracle import encode_variable, oracle
from tools.i8_weighted_ensemble_oracle import (
    OUTPUT_WORDS, combine_weighted, encode_weighted_batch, evaluate_weighted,
)
from tools.probe_mantleos_i8_weighted_guest import attributable_payload, cases


def packed(scores, outputs):
    winner = max(range(outputs), key=lambda i: (scores[i], -i))
    return winner + sum((s+16384) << (2+15*i) for i, s in enumerate(scores))


class WeightedEnsembleTests(unittest.TestCase):
    def test_sixteen_vector_independent_oracle_and_negative_controls(self):
        """Recompute the authenticated 16-vector result without wire helpers."""
        data = cases()[3]  # weight 128, authenticated FAT-shaped payload
        model_a, trust_a, model_b, trust_b, batch = data
        features = [x[0] for x in struct.iter_unpack("<I", batch[3:])]
        weight = struct.unpack_from("<H", batch)[0]
        self.assertEqual(len(features), 16)
        expected = []
        for feature in features:
            left = oracle(feature, model_a)
            right = oracle(feature, model_b)
            self.assertNotEqual(left, 255)
            self.assertNotEqual(right, 255)
            scores = [
                (weight * (((left >> (2 + 15*i)) & 32767) - 16384) +
                 (256 - weight) * (((right >> (2 + 15*i)) & 32767) - 16384)) // 256
                for i in range(3)
            ]
            winner = max(range(3), key=lambda i: (scores[i], -i))
            expected.append(winner + sum((s + 16384) << (2 + 15*i)
                                         for i, s in enumerate(scores)))
        actual = evaluate_weighted(*data)
        self.assertEqual(actual[5:7], (0, 16))
        self.assertEqual(actual[7:23], tuple(expected))
        # Each negative control must prevent execution, including a zero-weight
        # model, because authentication precedes coefficient application.
        tampered_model = model_b[:-1] + bytes([model_b[-1] ^ 1])
        self.assertEqual(evaluate_weighted(model_a, trust_a, tampered_model,
                                           trust_b, batch)[3], 0)
        self.assertEqual(evaluate_weighted(model_a, trust_a,
                                           model_b, bytes([trust_b[0] ^ 1]) + trust_b[1:],
                                           encode_weighted_batch(0, features))[3], 0)
        self.assertEqual(evaluate_weighted(model_a, trust_a, model_b, trust_b,
                                           batch[:-1])[5], 1)

    def test_fixed_point_arithmetic(self):
        rng = random.Random(58)
        boundaries = [(-16384, 16383, 0), (-1, 0, 1), (0, 0, 0), (16383, 16383, 16383)]
        values = boundaries + [tuple(rng.randrange(-16384, 16384) for _ in range(3)) for _ in range(256)]
        for outputs in range(1, 4):
            for a, b in zip(values, reversed(values)):
                a = tuple(a[i] if i < outputs else 0 for i in range(3))
                b = tuple(b[i] if i < outputs else 0 for i in range(3))
                left, right = packed(a, outputs), packed(b, outputs)
                for w in (0, 1, 63, 64, 127, 128, 129, 192, 255, 256):
                    expected = tuple((w*a[i] + (256-w)*b[i])//256 for i in range(3))
                    actual = combine_weighted(left, right, outputs, w)
                    self.assertEqual(actual, packed(expected, outputs))
                    self.assertEqual(actual, combine_weighted(right, left, outputs, 256-w))
                self.assertEqual(combine_weighted(left, right, outputs, 128), equal_combine(left, right, outputs))
                self.assertEqual(combine_weighted(left, right, outputs, 0), right)
                self.assertEqual(combine_weighted(left, right, outputs, 256), left)
        for w in (-1, 257, 65535):
            self.assertEqual(combine_weighted(0, 0, 1, w), 255)
        self.assertEqual(combine_weighted(255, 0, 1, 128), 255)

    def test_wire_and_rejection(self):
        model = encode_variable([(1, -2, 3, 0, 1)], [(2, 1), (-1, 3)])
        trusted = hashlib.sha256(model).digest()
        for w in (0, 1, 128, 256):
            batch = encode_weighted_batch(w, [0, 1])
            self.assertEqual(batch[:3], struct.pack("<HB", w, 2))
            self.assertEqual(batch[3:], struct.pack("<II", 0, 1))
            actual = evaluate_weighted(model, trusted, model, trusted, batch)
            self.assertEqual(actual[5:7], (0, 2))
            self.assertEqual(actual[7:9], (oracle(0, model), oracle(1, model)))
            self.assertEqual(actual[-1], w)
        for w in (-1, 257, 65535, True):
            with self.assertRaises(ValueError):
                encode_weighted_batch(w, [0])
        for weight in (257, 65535):
            batch = struct.pack("<HB", weight, 1) + bytes(4)
            result = evaluate_weighted(model, trusted, model, trusted, batch)
            self.assertEqual(result[5:], (1, 0, *((0,) * 16), 0))
        bad = encode_weighted_batch(128, [0] * 15 + [16])
        self.assertEqual(evaluate_weighted(model, trusted, model, trusted, bad)[5:],
                         (1, 0, *((0,) * 16), 0))

    def test_fixture_endpoints_and_authentication(self):
        data = cases()
        results = [evaluate_weighted(*case) for case in data]
        self.assertEqual([r[-1] for r in results[:7]], [0, 1, 64, 128, 192, 255, 256])
        self.assertTrue(all(r[5:7] == (0, 16) for r in results[:7]))
        a, ha, b, hb, batch = data[3]
        features = [x[0] for x in struct.iter_unpack("<I", batch[3:])]
        old = evaluate_ensemble(a, ha, b, hb, encode_batch16(features))
        self.assertEqual(results[3][:4] + results[3][5:23], old[:4] + old[5:])
        self.assertEqual((results[3][4], old[4]), (67, 65))
        self.assertTrue(all(r[6:] == (0, *((0,) * 16), 0) for r in results[7:]))
        # A zero coefficient never bypasses authentication of either model.
        self.assertEqual(results[10][3], 0)
        self.assertEqual(results[10][5], 2)

    def test_evidence_attribution(self):
        expected = (34, 1, 26, 1, 67, 0, 16, *range(16), 128)
        self.assertEqual(len(expected), OUTPUT_WORDS)
        payload = struct.pack("<24Q", *expected)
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
