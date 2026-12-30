#!/usr/bin/env python3
"""Check Linux exit_group dispatch encoding for the MantleOS process adapter."""
import struct
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _emit_linux_process_syscall, _MANTLEOS_LAYOUT,
)


class ExitGroupDispatchTests(unittest.TestCase):
    def test_group_exit_targets_native_exit(self):
        code = bytearray()
        _emit_linux_process_syscall(code, _MANTLEOS_LAYOUT)
        # Decode the additional compare and its relative branch independently.
        marker = bytes.fromhex("48 3d e7 00 00 00 0f 84")
        self.assertEqual(code.count(marker), 1)
        pos = code.index(marker) + len(marker)
        target = pos + 4 + struct.unpack_from("<i", code, pos)[0]
        self.assertEqual(code[target:target + 4], bytes.fromhex("31 c0 cd 80"))
        # The ordinary exit and unknown-syscall trap remain present.
        dispatch = code.index(bytes.fromhex("48 83 f8 01 0f 84"))
        self.assertEqual(code[dispatch + 10:dispatch + 16], bytes.fromhex("48 83 f8 3c 0f 84"))
        self.assertEqual(code[dispatch + 20:dispatch + 22], bytes.fromhex("0f 0b"))


if __name__ == "__main__":
    unittest.main()
