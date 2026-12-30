#!/usr/bin/env python3
"""Independently check bounded chunk dispatch and range guards."""
from pathlib import Path
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.probe_mantleos_write_chunk_guest import observed_chunks
from tools.probe_mantleos_write_rejection_guest import adapter_traps
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _MANTLEOS_LAYOUT, _emit_linux_process_syscall,
)


class ChunkTests(unittest.TestCase):
    def test_guards_and_chunk_size(self):
        body = bytearray()
        _emit_linux_process_syscall(body, _MANTLEOS_LAYOUT)
        at = body.index(bytes.fromhex("48 81 fa 00 02 00 00 0f 87"))
        chunk = at + 13 + struct.unpack_from("<i", body, at + 9)[0]
        self.assertEqual(body[chunk:chunk + 7], bytes.fromhex("48 81 fa 00 10 00 00"))
        loop = body.index(bytes.fromhex("4c 89 ca 48 81 fa 00 02 00 00"), chunk)
        self.assertEqual(body[loop + 10:loop + 17], bytes.fromhex("76 05 ba 00 02 00 00"))
        # The full-range checks must precede the first kernel write.
        self.assertEqual(body[chunk + 13:chunk + 20], bytes.fromhex("48 81 fe 00 00 00 04"))
        self.assertEqual(body[chunk + 26:chunk + 42], bytes.fromhex(
            "49 bb 00 00 1f 04 00 00 00 00 49 29 d3 4c 39 de"))
        header = bytearray(120)
        struct.pack_into("<Q", header, 32, 64)
        struct.pack_into("<HH", header, 54, 56, 1)
        struct.pack_into("<IIQQQQQQ", header, 64, 1, 5, 120, 0x4000000, 0,
                         len(body), len(body), 1)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture"
            path.write_bytes(header + body)
            self.assertEqual(len(adapter_traps(path)), 1)
            body[chunk + 9] ^= 1  # Redirect the length guard.
            path.write_bytes(header + body)
            with self.assertRaisesRegex(ValueError, "chunked write guards"):
                adapter_traps(path)

    def test_exact_chunk_evidence(self):
        prefix, suffix = b"\n> spawn\n", b"SP E=04000000"
        output = b"..!.."+ b"A" * 512 + b"..." + b"A"
        self.assertTrue(observed_chunks(prefix + output + suffix, 513))
        for bad in (output[:-1], output + b"A", output.replace(b"...", b"X", 1)):
            self.assertFalse(observed_chunks(prefix + bad + suffix, 513))


if __name__ == "__main__":
    unittest.main()
