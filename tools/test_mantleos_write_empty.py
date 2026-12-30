#!/usr/bin/env python3
"""Check zero-length write control flow and serial attribution."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_write_empty_guest import observed_output
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _MANTLEOS_LAYOUT, _emit_linux_process_syscall, _emit_restore_flags_with_layout,
)


class EmptyWriteTests(unittest.TestCase):
    def test_empty_branch_skips_pointer_and_kernel_write(self):
        body = bytearray()
        _emit_linux_process_syscall(body, _MANTLEOS_LAYOUT)
        test = bytes.fromhex("48 85 d2 75 07 31 c0 e9")
        at = body.index(test)
        self.assertEqual(body[at + 12:at + 15], bytes.fromhex("48 81 fe"))
        target = at + 12 + struct.unpack_from("<i", body, at + 8)[0]
        restore = bytearray()
        _emit_restore_flags_with_layout(restore, _MANTLEOS_LAYOUT)
        self.assertEqual(body[target:target + len(restore)], restore)
        # Descriptor and length checks precede the shortcut.
        self.assertIn(bytes.fromhex("48 83 ff 01"), body[:at])
        self.assertIn(bytes.fromhex("48 81 fa 00 02 00 00"), body[:at])

    def test_serial_evidence(self):
        prefix, suffix = b"\n> spawn\n", b"SP E=04000000"
        for output in (b"", b"!", b"..!.."):
            self.assertTrue(observed_output(prefix + output + suffix, b""))
        for output in (b"X", b"!DATA", b"!!"):
            self.assertFalse(observed_output(prefix + output + suffix, b""))
        self.assertTrue(observed_output(prefix + b"..!..DATA.." + suffix, b"DATA"))
        for output in (b"!DAT", b"!DATAx", b"!DAXA", b"DATA"):
            self.assertFalse(observed_output(prefix + output + suffix, b"DATA"))


if __name__ == "__main__":
    unittest.main()
