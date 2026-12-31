#!/usr/bin/env python3
"""Host checks for the cold-persistence guest and independent wire oracle."""
import hashlib
import struct
import unittest

from probe_mantleos_chain_persist_guest import (
    FRAME_BEGIN, FRAME_END, SNAP_SIZE, extract_snapshot, fixture_source, vectors_persist,
)
from test_mantleos_chain_fat_signed_guest import verify
from test_chain_replay_ed25519 import block_hash, root


class PersistenceGuestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = vectors_persist()

    def test_independent_snapshot_and_successor(self):
        cp, snap, first, second, registry, head2 = self.v
        genesis = bytes(range(32))
        root1 = root([75, 25, 0], [1, 0, 0])
        head1 = block_hash(1, 101, 123, genesis, root1)
        checkpoint = b"UBEL-CKPT-v1\0" + struct.pack(">QQQ", 77, 1, 101) + head1
        checkpoint += struct.pack(">Q6Q", 3, 75, 1, 25, 0, 0, 0)
        self.assertEqual(snap, b"UBEL-SNAP-v1\0" + struct.pack(">Q", 125) + checkpoint + registry)
        self.assertEqual(len(snap), SNAP_SIZE)
        self.assertEqual(first[24:56], genesis)
        self.assertEqual(second[24:56], head1)
        root2 = root([75, 15, 10], [1, 1, 0])
        self.assertEqual(head2, block_hash(2, 102, 456, head1, root2))
        message = b"UBEL-XFER-v1\0" + struct.pack(">QQQQQ", 77, 1, 2, 0, 10)
        self.assertEqual(second[120:152], registry[32:64])
        self.assertTrue(verify(second[120:152], message, second[152:]))
        self.assertFalse(verify(second[120:152], message.replace(b"v1", b"v2"), second[152:]))
        self.assertNotEqual(hashlib.sha256(snap).digest(), hashlib.sha256(snap[:-1] + bytes([snap[-1] ^ 1])).digest())

    def test_frame_is_exact_and_unique(self):
        snap = self.v[1]
        frame = FRAME_BEGIN + snap.hex().encode() + FRAME_END
        actual, remainder = extract_snapshot(b"!" + frame + b".", snap)
        self.assertEqual(actual, snap)
        self.assertEqual(remainder, b"!.")
        for malformed in (frame + frame, frame[:-1], FRAME_BEGIN + b"0" * (2 * SNAP_SIZE) + FRAME_END,
                          FRAME_BEGIN + b"z" * (2 * SNAP_SIZE) + FRAME_END,
                          FRAME_BEGIN + snap.hex().encode()[:-2] + FRAME_END):
            with self.subTest(malformed=malformed[:20]), self.assertRaises(ValueError):
                extract_snapshot(malformed, snap)

    def test_distinct_fat_cases(self):
        for case, size in ((0, 341), (1, 458), (2, 458)):
            source = fixture_source(case, self.v)
            self.assertIn(f"__ubeloer_syscall3(30, name_ptr, dest, {size})", source)
        with self.assertRaises(ValueError):
            fixture_source(3, self.v)


if __name__ == "__main__":
    unittest.main()
