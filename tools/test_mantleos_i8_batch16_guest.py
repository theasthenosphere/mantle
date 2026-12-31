#!/usr/bin/env python3
"""Check bounded 16-vector batches and complete guest evidence."""
import hashlib
from pathlib import Path
import random
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
from tools.i8_batch16_oracle import CAPACITY, INPUT_CAPACITY, OUTPUT_WORDS, encode_batch16, evaluate16
from tools.i8_batch_fat_oracle import encode_batch, evaluate, model_result
from tools.i8_variable_network_oracle import encode_variable, oracle
from tools.probe_mantleos_i8_batch16_guest import attributable_payload, cases


class Batch16Tests(unittest.TestCase):
    def test_capacity_and_reference_agreement(self):
        self.assertEqual((CAPACITY, INPUT_CAPACITY, OUTPUT_WORDS), (16, 65, 21))
        rng = random.Random(5616)
        for h in range(1, 4):
            for o in range(1, 4):
                hidden = [tuple(rng.randrange(-128, 128) for _ in range(5)) for _ in range(h)]
                output = [tuple(rng.randrange(-128, 128) for _ in range(h+1)) for _ in range(o)]
                model = encode_variable(hidden, output)
                trusted = hashlib.sha256(model).digest()
                features = [int.from_bytes(bytes(rng.randrange(-15, 16) & 255 for _ in range(4)), "little")
                            for _ in range(16)]
                for count in range(1, 17):
                    batch = encode_batch16(features[:count])
                    expected = tuple(oracle(f, model) for f in features[:count])
                    self.assertEqual(tuple(model_result(f, model) for f in features[:count]), expected)
                    self.assertEqual(evaluate16(model, trusted, batch),
                                     (len(model), 1, len(batch), 0, count, *expected, *((0,) * (16-count))))
                    if count <= 4:
                        old = evaluate(model, trusted, encode_batch(features[:count]))
                        self.assertEqual(evaluate16(model, trusted, batch)[:9], old)
        for features in ([], [0] * 17, [1 << 32], [-1], [True]):
            with self.assertRaises(ValueError):
                encode_batch16(features)

    def test_rejects_invalid_vectors_without_partial_results(self):
        model, trusted, batch = cases()[0]
        for pos in range(16):
            bad = bytearray(batch)
            bad[1 + 4*pos + pos % 4] = 0xf0
            self.assertEqual(evaluate16(model, trusted, bytes(bad)),
                             (len(model), 1, 65, 1, 0, *((0,) * 16)))
        for invalid, status in ((b"", 0), (bytes([0]), 1), (bytes([17]) + bytes(64), 65),
                                (batch[:-1], 64), (batch + bytes(1), (-27) & 0xffffffff),
                                (None, (-2) & 0xffffffff)):
            self.assertEqual(evaluate16(model, trusted, invalid),
                             (len(model), 1, status, 1, 0, *((0,) * 16)))

    def test_fixture_authentication_and_boundaries(self):
        data = cases()
        results = [evaluate16(*case) for case in data]
        self.assertEqual([r[4] for r in results[:3]], [16, 5, 1])
        self.assertTrue(all(r[3] == 1 and not any(r[4:]) for r in results[3:8]))
        self.assertEqual(results[8][1:4], (0, 0xffffffff, 2))
        self.assertEqual(results[9][1:5], (1, 65, 1, 0))
        self.assertEqual(results[10][0:4], ((-2) & 0xffffffff, 2, 0xffffffff, 2))

    def test_evidence_requires_all_words_and_single_exit(self):
        expected = (34, 1, 65, 0, 16, *range(16))
        payload = struct.pack("<21Q", *expected)
        entry = 0x4000030
        launch = b"\n> run g0.elf\n"
        exit_line = f"SP E={entry:08X} X=0000002A K=1\n".encode()
        good = launch + b".!" + payload + b"." + exit_line + b"RDY>"
        check = lambda tail: attributable_payload(tail, "g0.elf", entry, expected)
        self.assertEqual(check(good), payload)
        for bad in (payload + exit_line, good + exit_line, good + b"F V=0",
                    good.replace(payload, payload[:-8]), good.replace(b"0000002A", b"0000002B"),
                    good.replace(launch, b"\n> run g1.elf\n")):
            self.assertIsNone(check(bad))


if __name__ == "__main__":
    unittest.main()
