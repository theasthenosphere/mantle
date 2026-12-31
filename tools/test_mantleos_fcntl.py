#!/usr/bin/env python3
"""Check the bounded fcntl query dispatch and rejection paths."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _MANTLEOS_LAYOUT, _emit_linux_process_syscall, _emit_restore_flags_with_layout,
)


class FcntlTests(unittest.TestCase):
    def test_query_guards_and_resume(self):
        body = bytearray()
        _emit_linux_process_syscall(body, _MANTLEOS_LAYOUT)
        dispatch = body.index(bytes.fromhex("48 83 f8 48 0f 84"))
        at = dispatch + 10 + struct.unpack_from("<i", body, dispatch + 6)[0]
        self.assertEqual(body[at:at + 6], bytes.fromhex("48 83 ff 02 0f 87"))
        self.assertEqual(body[at + 10:at + 16], bytes.fromhex("48 83 fe 01 0f 84"))
        self.assertEqual(body[at + 20:at + 26], bytes.fromhex("48 83 fe 03 0f 85"))
        self.assertEqual(body[at + 30:at + 35], bytes.fromhex("48 85 ff 0f 84"))
        for end in (10, 30):
            trap = at + end + struct.unpack_from("<i", body, at + end - 4)[0]
            self.assertEqual(body[trap:trap + 2], b"\x0f\x0b")
        for end in (20, 39):
            zero = at + end + struct.unpack_from("<i", body, at + end - 4)[0]
            self.assertEqual(body[zero:zero + 3], bytes.fromhex("31 c0 e9"))
        self.assertEqual(body[at + 39:at + 45], bytes.fromhex("b8 01 00 00 00 e9"))
        restore = bytearray()
        _emit_restore_flags_with_layout(restore, _MANTLEOS_LAYOUT)
        for end in (49, 56):
            resume = at + end + struct.unpack_from("<i", body, at + end - 4)[0]
            self.assertEqual(body[resume:resume + len(restore)], restore)


if __name__ == "__main__":
    unittest.main()
