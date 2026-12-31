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
        self.assertEqual(len(WRITEV_BODY), 288)
        self.assertEqual(hashlib.sha256(WRITEV_BODY).hexdigest(),
                         "ebd20c79095b65d783393fb83193c9c72bfe59ccbad48b6053f0cba52a73bbff")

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
        self.assertEqual(0x0a + struct.unpack_from("<i", body, 0x06)[0], 0x14)
        self.assertEqual(body[0x0a:0x0e], bytes.fromhex("48 83 ff 02"))
        for offset in (0x0e, 0x21, 0x2e, 0x48, 0x6b, 0x7b, 0x91, 0xa4, 0xf4):
            self.assertEqual(offset + 6 + struct.unpack_from("<i", body, offset + 2)[0], bad)
        self.assertEqual(body[0x64:0x6b], bytes.fromhex("48 81 fa 00 10 00 00"))
        self.assertEqual(body[0x74:0x7b], bytes.fromhex("49 81 fa 00 10 00 00"))
        self.assertEqual(0x100 + 6 + struct.unpack_from("<i", body, 0x102)[0], 0xcd)
        self.assertEqual(body.count(bytes.fromhex("cd80")), 1)

    def test_empty_count_branches_to_zero_return(self):
        body = WRITEV_BODY
        self.assertEqual(body[0x14:0x19], bytes.fromhex("48 85 d2 0f 84"))
        target = 0x1d + struct.unpack_from("<i", body, 0x19)[0]
        self.assertEqual(body[target:], bytes.fromhex("31 c0 90"))

    def test_empty_output_requires_only_exit_marker(self):
        prefix, suffix = b"\n> spawn\n", b"SP E=04000000"
        for output in (b"", b"!", b"..!..", b"..."):
            self.assertTrue(observed_chunks(prefix + output + suffix, ()))
        for output in (b"!!", b"!X", b"!ABCD"):
            self.assertFalse(observed_chunks(prefix + output + suffix, ()))
        self.assertTrue(observed_chunks(prefix + b"!efgh." + suffix, (b"efgh",)))
        self.assertFalse(observed_chunks(prefix + b"!efg." + suffix, (b"efgh",)))

    def test_chunked_output_preserves_vector_order(self):
        chunks = (b"A" * 512, b"A", b"B" * 511)
        prefix, suffix = b"\n> spawn\n!", b"SP E=04000000"
        self.assertTrue(observed_chunks(prefix + b".".join(chunks) + suffix, chunks))
        for bad in (b"A" * 512 + b"B" * 511, b"B" * 511 + b"A" * 513,
                    b"A" * 513 + b"B" * 512):
            self.assertFalse(observed_chunks(prefix + bad + suffix, chunks))

    def test_output_requires_both_chunks(self):
        prefix, suffix = b"\n> spawn\n!", b"SP E=04000000"
        for output in (b"ABCDEFGH", b"ABCD.EFGH.", b"..ABCD.EFGH."):
            self.assertTrue(observed_output(prefix + output + suffix, b"ABCDEFGH"))
        for output in (b"ABCD", b"ABCDXEFGH", b"ABCD.EFGX", b"ABCDEFGHX", b".XABCDEFGH", b"..ABCD.EFGH.X"):
            self.assertFalse(observed_output(prefix + output + suffix, b"ABCDEFGH"))


if __name__ == "__main__":
    unittest.main()
