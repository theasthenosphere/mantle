#!/usr/bin/env python3
"""Validate bounded EOF readv dispatch and fail-closed guard targets."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _MANTLEOS_LAYOUT, _emit_linux_process_syscall, _emit_restore_flags_with_layout,
)


class ReadvTests(unittest.TestCase):
    def test_guards_and_resume(self):
        body = bytearray()
        _emit_linux_process_syscall(body, _MANTLEOS_LAYOUT)
        dispatch = body.index(bytes.fromhex("48 83 f8 13 0f 84"))
        readv = dispatch + 10 + struct.unpack_from("<i", body, dispatch + 6)[0]
        self.assertEqual(body[readv:readv + 3], bytes.fromhex("48 85 ff"))
        self.assertEqual(body[readv + 9:readv + 13], bytes.fromhex("48 83 fa 04"))
        self.assertEqual(body[readv + 28:readv + 35], bytes.fromhex("48 81 fe 00 00 00 04"))
        self.assertEqual(body[readv + 51:readv + 64], bytes.fromhex(
            "48 89 d0 48 c1 e0 04 49 29 c3 4c 39 de"))
        self.assertEqual(body[readv + 78:readv + 86], bytes.fromhex("49 81 7b 08 00 10 00 00"))
        self.assertEqual(body[readv + 92:readv + 96], bytes.fromhex("49 03 7b 08"))
        self.assertEqual(body[readv + 96:readv + 103], bytes.fromhex("48 81 ff 00 10 00 00"))
        for end in (9, 19, 41, 70, 92, 109):
            trap = readv + end + struct.unpack_from("<i", body, readv + end - 4)[0]
            self.assertEqual(body[trap:trap + 2], b"\x0f\x0b")
        empty = readv + 28 + struct.unpack_from("<i", body, readv + 24)[0]
        self.assertEqual(body[empty:empty + 3], bytes.fromhex("31 c0 e9"))
        resume = empty + 7 + struct.unpack_from("<i", body, empty + 3)[0]
        restore = bytearray()
        _emit_restore_flags_with_layout(restore, _MANTLEOS_LAYOUT)
        self.assertEqual(body[resume:resume + len(restore)], restore)


if __name__ == "__main__":
    unittest.main()
