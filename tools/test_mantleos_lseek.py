#!/usr/bin/env python3
"""Check lseek emission and compare the profile with a host pipe oracle."""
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


def profile_lseek(fd, whence):
    if fd not in (0, 1, 2):
        return -errno.EBADF
    if whence not in range(5):
        return -errno.EINVAL
    return -errno.ESPIPE


class LseekTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux pipe semantics")
    def test_host_pipe_oracle(self):
        read_fd, write_fd = os.pipe()
        try:
            for fd, host_fd in enumerate((read_fd, write_fd, write_fd, -1)):
                for whence in (*range(-1, 6), 99):
                    for offset in (-1, 0, 17):
                        with self.subTest(fd=fd, whence=whence, offset=offset):
                            try:
                                os.lseek(host_fd, offset, whence)
                            except OSError as exc:
                                self.assertEqual(-exc.errno, profile_lseek(fd, whence))
                            else:
                                self.fail("pipe unexpectedly seekable")
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_dispatch_and_errno_paths(self):
        body = bytearray()
        _emit_linux_process_syscall(body, _MANTLEOS_LAYOUT)
        dispatch = body.index(bytes.fromhex("48 83 f8 08 0f 84"))
        at = dispatch + 10 + struct.unpack_from("<i", body, dispatch + 6)[0]
        self.assertEqual(body[at:at + 6], bytes.fromhex("48 83 ff 02 0f 86"))
        valid = at + 10 + struct.unpack_from("<i", body, at + 6)[0]
        self.assertEqual(valid, at + 22)
        self.assertEqual(body[at + 10:at + 13], bytes.fromhex("48 c7 c0"))
        self.assertEqual(struct.unpack_from("<i", body, at + 13)[0], -errno.EBADF)
        self.assertEqual(body[valid:valid + 6], bytes.fromhex("48 83 fa 04 0f 86"))
        pipe = valid + 10 + struct.unpack_from("<i", body, valid + 6)[0]
        self.assertEqual(pipe, at + 44)
        self.assertEqual(struct.unpack_from("<i", body, valid + 13)[0], -errno.EINVAL)
        self.assertEqual(struct.unpack_from("<i", body, pipe + 3)[0], -errno.ESPIPE)
        restore = bytearray()
        _emit_restore_flags_with_layout(restore, _MANTLEOS_LAYOUT)
        for end in (at + 22, valid + 22, pipe + 12):
            target = end + struct.unpack_from("<i", body, end - 4)[0]
            self.assertEqual(body[target:target + len(restore)], restore)


if __name__ == "__main__":
    unittest.main()
