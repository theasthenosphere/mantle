#!/usr/bin/env python3
"""Check bounded writev branch targets and serial attribution."""
import hashlib
import struct
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ubeloer_primitives.self_compiler.mom.linux_writev import (
    WRITEV_BODY, _Code, emit_writev_body,
)
from tools.probe_mantleos_writev_guest import observed_output


class WritevTests(unittest.TestCase):
    def test_body_matches_original_assembled_bytes(self):
        self.assertEqual(emit_writev_body(), WRITEV_BODY)
        self.assertEqual(len(WRITEV_BODY), 182)
        self.assertEqual(hashlib.sha256(WRITEV_BODY).hexdigest(),
                         "dfea75b1f07b78db17f1e115b40fc107cd4d3ec271320dfeb879b6385ca12f27")

    def test_branch_fixup_errors(self):
        code = _Code()
        code.label("here")
        with self.assertRaises(ValueError):
            code.label("here")
        code.branch("ne", "missing")
        with self.assertRaises(KeyError):
            code.finish()
        code = _Code()
        code.branch("ne", "far", short=True)
        code.emit("90" * 128)
        code.label("far")
        with self.assertRaises(struct.error):
            code.finish()

    def test_guard_branches_target_ud2(self):
        body = WRITEV_BODY
        self.assertEqual(body[-3:], bytes.fromhex("0f0b90"))
        bad = len(body) - 3
        for offset in (4, 14, 24, 37):
            self.assertEqual(offset + 6 + struct.unpack_from("<i", body, offset + 2)[0], bad)
        for offset in (63, 94, 106, 115, 130, 163):
            self.assertEqual(offset + 2 + struct.unpack_from("<b", body, offset + 1)[0], bad)
        self.assertEqual(body.count(bytes.fromhex("cd80")), 1)

    def test_output_requires_both_chunks(self):
        prefix, suffix = b"\n> spawn\n!", b"SP E=04000000"
        for output in (b"ABCDEFGH", b"ABCD.EFGH.", b"..ABCD.EFGH."):
            self.assertTrue(observed_output(prefix + output + suffix, b"ABCDEFGH"))
        for output in (b"ABCD", b"ABCDXEFGH", b"ABCD.EFGX", b"ABCDEFGHX", b".XABCDEFGH", b"..ABCD.EFGH.X"):
            self.assertFalse(observed_output(prefix + output + suffix, b"ABCDEFGH"))


if __name__ == "__main__":
    unittest.main()
