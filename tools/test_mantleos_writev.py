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
from tools.probe_mantleos_writev_guest import observed_chunks, observed_output


class WritevTests(unittest.TestCase):
    def test_body_is_deterministic(self):
        self.assertEqual(emit_writev_body(), WRITEV_BODY)
        self.assertEqual(len(WRITEV_BODY), 193)
        self.assertEqual(hashlib.sha256(WRITEV_BODY).hexdigest(),
                         "f598fc6f56900caa8bc05377e9247756c1eae06c166e8c282686da53b6303f4a")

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
        self.assertEqual(body[-5:], bytes.fromhex("0f0b31c090"))
        bad = len(body) - 5
        for offset in (4, 23, 36):
            self.assertEqual(offset + 6 + struct.unpack_from("<i", body, offset + 2)[0], bad)
        for offset in (62, 93, 105, 119, 134, 172):
            self.assertEqual(offset + 2 + struct.unpack_from("<b", body, offset + 1)[0], bad)
        self.assertEqual(body.count(bytes.fromhex("cd80")), 1)

    def test_empty_count_branches_to_zero_return(self):
        body = WRITEV_BODY
        self.assertEqual(body[10:15], bytes.fromhex("48 85 d2 0f 84"))
        target = 19 + struct.unpack_from("<i", body, 15)[0]
        self.assertEqual(body[target:], bytes.fromhex("31 c0 90"))

    def test_empty_output_requires_only_exit_marker(self):
        prefix, suffix = b"\n> spawn\n", b"SP E=04000000"
        for output in (b"", b"!", b"..!..", b"..."):
            self.assertTrue(observed_chunks(prefix + output + suffix, ()))
        for output in (b"!!", b"!X", b"!ABCD"):
            self.assertFalse(observed_chunks(prefix + output + suffix, ()))
        self.assertTrue(observed_chunks(prefix + b"!efgh." + suffix, (b"efgh",)))
        self.assertFalse(observed_chunks(prefix + b"!efg." + suffix, (b"efgh",)))

    def test_output_requires_both_chunks(self):
        prefix, suffix = b"\n> spawn\n!", b"SP E=04000000"
        for output in (b"ABCDEFGH", b"ABCD.EFGH.", b"..ABCD.EFGH."):
            self.assertTrue(observed_output(prefix + output + suffix, b"ABCDEFGH"))
        for output in (b"ABCD", b"ABCDXEFGH", b"ABCD.EFGX", b"ABCDEFGHX", b".XABCDEFGH", b"..ABCD.EFGH.X"):
            self.assertFalse(observed_output(prefix + output + suffix, b"ABCDEFGH"))


if __name__ == "__main__":
    unittest.main()
