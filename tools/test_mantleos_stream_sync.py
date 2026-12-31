#!/usr/bin/env python3
"""Compare stream sync errors with Linux pipes and check emitted paths."""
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


class StreamSyncTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux pipe semantics")
    def test_host_pipe_oracle(self):
        read_fd, write_fd = os.pipe()
        closed_fd = os.dup(read_fd)
        os.close(closed_fd)
        try:
            for fn in (os.fsync, os.fdatasync):
                for fd, expected in ((read_fd, errno.EINVAL), (write_fd, errno.EINVAL),
                                     (closed_fd, errno.EBADF)):
                    with self.subTest(operation=fn.__name__, fd=fd):
                        with self.assertRaises(OSError) as caught:
                            fn(fd)
                        self.assertEqual(caught.exception.errno, expected)
        finally:
            os.close(read_fd)
            os.close(write_fd)

    def test_dispatch_and_errno(self):
        body = bytearray()
        _emit_linux_process_syscall(body, _MANTLEOS_LAYOUT)
        targets = []
        for number in (74, 75):
            at = body.index(bytes.fromhex("48 83 f8") + bytes((number, 0x0f, 0x84)))
            targets.append(at + 10 + struct.unpack_from("<i", body, at + 6)[0])
        self.assertEqual(targets[0], targets[1])
        at = targets[0]
        self.assertEqual(body[at:at + 6], bytes.fromhex("48 83 ff 02 0f 86"))
        stream = at + 10 + struct.unpack_from("<i", body, at + 6)[0]
        self.assertEqual(struct.unpack_from("<i", body, at + 13)[0], -errno.EBADF)
        self.assertEqual(struct.unpack_from("<i", body, stream + 3)[0], -errno.EINVAL)
        restore = bytearray()
        _emit_restore_flags_with_layout(restore, _MANTLEOS_LAYOUT)
        for end in (at + 22, stream + 12):
            resume = end + struct.unpack_from("<i", body, end - 4)[0]
            self.assertEqual(body[resume:resume + len(restore)], restore)


if __name__ == "__main__":
    unittest.main()
