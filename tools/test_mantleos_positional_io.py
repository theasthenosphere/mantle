#!/usr/bin/env python3
"""Compare positional I/O profile errors with Linux pipes and check emission."""
import errno
import os
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _MANTLEOS_LAYOUT, _emit_linux_process_syscall, _emit_restore_flags_with_layout,
)


def profile_result(fd, offset):
    if offset < 0:
        return -errno.EINVAL
    if fd not in (0, 1, 2):
        return -errno.EBADF
    return -errno.ESPIPE


class PositionalTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux pipe semantics")
    def test_host_pipe_oracle(self):
        read_fd, write_fd = os.pipe()
        try:
            for operation in ("pread", "pwrite"):
                for fd, host_fd in enumerate((read_fd, write_fd, write_fd, -1)):
                    for offset in (-1, 0, 17):
                        for count in (0, 1, 4096):
                            with self.subTest(operation=operation, fd=fd, offset=offset, count=count):
                                try:
                                    if operation == "pread":
                                        os.pread(host_fd, count, offset)
                                    else:
                                        os.pwrite(host_fd, b"x" * count, offset)
                                except OSError as exc:
                                    self.assertEqual(-exc.errno, profile_result(fd, offset))
                                else:
                                    self.fail("pipe unexpectedly supported positional I/O")
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_dispatch_and_errno_precedence(self):
        body = bytearray()
        _emit_linux_process_syscall(body, _MANTLEOS_LAYOUT)
        targets = []
        for number in (17, 18):
            at = body.index(bytes.fromhex("48 83 f8") + bytes((number, 0x0f, 0x84)))
            targets.append(at + 10 + struct.unpack_from("<i", body, at + 6)[0])
        self.assertEqual(targets[0], targets[1])
        at = targets[0]
        self.assertEqual(body[at:at + 5], bytes.fromhex("4d 85 d2 0f 88"))
        negative = at + 9 + struct.unpack_from("<i", body, at + 5)[0]
        self.assertEqual(body[at + 9:at + 15], bytes.fromhex("48 83 ff 02 0f 86"))
        pipe = at + 19 + struct.unpack_from("<i", body, at + 15)[0]
        for pos, error in ((at + 19, errno.EBADF), (negative, errno.EINVAL), (pipe, errno.ESPIPE)):
            self.assertEqual(body[pos:pos + 3], bytes.fromhex("48 c7 c0"))
            self.assertEqual(struct.unpack_from("<i", body, pos + 3)[0], -error)
            self.assertEqual(body[pos + 7], 0xe9)
            resume = pos + 12 + struct.unpack_from("<i", body, pos + 8)[0]
            restore = bytearray()
            _emit_restore_flags_with_layout(restore, _MANTLEOS_LAYOUT)
            self.assertEqual(body[resume:resume + len(restore)], restore)


if __name__ == "__main__":
    unittest.main()
