#!/usr/bin/env python3
"""Regression tests for write-sequence serial evidence."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_write_sequence_guest import observed_write_sequence


class WriteSequenceEvidenceTests(unittest.TestCase):
    def test_optional_debug_periods(self):
        for output in (b"ABCDEFGH", b"ABCD.EFGH", b"ABCD.EFGH.",
                       b"ABCD...EFGH..", b"..ABCD.EFGH."):
            with self.subTest(output=output):
                self.assertTrue(observed_write_sequence(
                    b"echo\n> spawn\n!" + output + b"SP E=04000000", b"ABCDEFGH"))

    def test_rejects_missing_wrong_or_unattributed_bytes(self):
        for output in (b"ABCD", b"ABC.EFGH", b"ABCDXEFGH", b"ABCD.EFGX",
                       b"ABCD.EFGHX", b".XABCDEFGH", b"ABCDEFGHABCDEFGH"):
            with self.subTest(output=output):
                self.assertFalse(observed_write_sequence(
                    b"\n> spawn\n!" + output + b"SP E=04000000", b"ABCDEFGH"))
        self.assertFalse(observed_write_sequence(b"ABCDEFGHSP E=04000000", b"ABCDEFGH"))
        self.assertFalse(observed_write_sequence(b"\n> spawn\n!ABCDEFGH", b"ABCDEFGH"))
        self.assertFalse(observed_write_sequence(b"\n> spawn\n!ABCDEFGHSP E=", b"ABC"))


if __name__ == "__main__":
    unittest.main()
