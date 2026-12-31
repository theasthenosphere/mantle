#!/usr/bin/env python3
"""Host checks for authenticated FAT checkpoint replay fixtures."""
import hashlib
import struct
import unittest

from probe_mantleos_chain_fat_checkpoint_guest import (
    CHECKPOINT_SIZE, MARKERS, case_bytes, fixture_source, vectors_checkpoint,
)
from test_chain_replay_ed25519 import KEYS, block_hash, record, root
from test_mantleos_chain_fat_signed_guest import verify


class CheckpointGuestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = vectors_checkpoint()

    def test_checkpoint_and_signed_record(self):
        cp, signed, registry, head = self.data
        expected = b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", 77, 0, 100) + bytes(range(32))
        expected += struct.pack(">Q6Q", 3, 100, 0, 0, 0, 0, 0)
        self.assertEqual(cp, expected)
        self.assertEqual(len(cp), CHECKPOINT_SIZE)
        expected_root = root([75, 25, 0], [1, 0, 0])
        self.assertEqual(signed, record(1, 101, 123, bytes(range(32)), expected_root, 0, 1, 0, 25))
        self.assertEqual(head, block_hash(1, 101, 123, bytes(range(32)), expected_root))
        message = b"UBEL-XFER-v1\0" + struct.pack(">QQQQQ", 77, 0, 1, 0, 25)
        self.assertEqual(registry[:32], KEYS[0])
        self.assertTrue(verify(registry[:32], message, signed[152:216]))

    def test_each_corruption_is_isolated(self):
        cp, signed, registry, _ = self.data
        good, bad_cp, bad_sig = (case_bytes(self.data, case) for case in range(3))
        self.assertEqual(good, cp + signed)
        self.assertEqual([i for i, (a, b) in enumerate(zip(good, bad_cp)) if a != b], [84])
        self.assertEqual([i for i, (a, b) in enumerate(zip(good, bad_sig)) if a != b],
                         [CHECKPOINT_SIZE + 184])
        self.assertNotEqual(hashlib.sha256(cp).digest(), hashlib.sha256(bad_cp[:CHECKPOINT_SIZE]).digest())
        message = b"UBEL-XFER-v1\0" + struct.pack(">QQQQQ", 77, 0, 1, 0, 25)
        self.assertFalse(verify(registry[:32], message, bad_sig[CHECKPOINT_SIZE+152:]))
        self.assertEqual(len(set(MARKERS)), 3)

    def test_case_binding(self):
        for case in range(3):
            source = fixture_source(case, self.data)
            self.assertIn("__ubeloer_syscall3(30, name_ptr, dest, 341)", source)
            self.assertIn(f"chain_checkpoint_guest({case},", source)
        with self.assertRaises(ValueError):
            case_bytes(self.data, 3)


if __name__ == "__main__":
    unittest.main()
