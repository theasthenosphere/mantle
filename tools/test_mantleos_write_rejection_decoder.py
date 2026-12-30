#!/usr/bin/env python3
"""Check that the rejection probe validates the empty-write resume target."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_write_rejection_guest import adapter_traps
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _MANTLEOS_LAYOUT, _emit_linux_process_syscall,
)


class DecoderTests(unittest.TestCase):
    def test_rejects_redirected_empty_resume(self):
        body = bytearray()
        _emit_linux_process_syscall(body, _MANTLEOS_LAYOUT)
        header = bytearray(120)
        struct.pack_into("<Q", header, 32, 64)
        struct.pack_into("<HH", header, 54, 56, 1)
        struct.pack_into("<IIQQQQQQ", header, 64, 1, 5, 120, 0x4000000, 0,
                         len(body), len(body), 1)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture"
            path.write_bytes(header + body)
            self.assertEqual(len(adapter_traps(path)), 1)
            at = body.index(bytes.fromhex("48 85 d2 75 07 31 c0 e9"))
            body[at + 8] ^= 1
            path.write_bytes(header + body)
            with self.assertRaisesRegex(ValueError, "resume target"):
                adapter_traps(path)


if __name__ == "__main__":
    unittest.main()
