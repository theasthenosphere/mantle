#!/usr/bin/env python3
"""Check bounded EOF-stdin-read dispatch and rejection targets."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _MANTLEOS_LAYOUT, _emit_linux_process_syscall, _emit_restore_flags_with_layout,
)


class EmptyReadTests(unittest.TestCase):
    def test_dispatch_and_guards(self):
        body = bytearray()
        _emit_linux_process_syscall(body, _MANTLEOS_LAYOUT)
        dispatch = body.index(bytes.fromhex("48 85 c0 0f 84"))
        read = dispatch + 9 + struct.unpack_from("<i", body, dispatch + 5)[0]
        self.assertEqual(body[read:read + 5], bytes.fromhex("48 85 ff 0f 85"))
        self.assertEqual(body[read + 9:read + 16], bytes.fromhex("48 81 fa 00 10 00 00"))
        self.assertEqual(body[read + 16:read + 18], bytes.fromhex("0f 87"))
        for end in (read + 9, read + 22):
            trap = end + struct.unpack_from("<i", body, end - 4)[0]
            self.assertEqual(body[trap:trap + 2], b"\x0f\x0b")
        self.assertEqual(body[read + 22:read + 25], bytes.fromhex("31 c0 e9"))
        resume = read + 29 + struct.unpack_from("<i", body, read + 25)[0]
        restore = bytearray()
        _emit_restore_flags_with_layout(restore, _MANTLEOS_LAYOUT)
        self.assertEqual(body[resume:resume + len(restore)], restore)


if __name__ == "__main__":
    unittest.main()
