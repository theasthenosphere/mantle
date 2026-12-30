"""Contract tests for the bounded static AT_EXECFN startup entry."""
import struct
import unittest
from unittest.mock import patch

from ubeloer_primitives.self_compiler.mom import native_materialize as native
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind, MicroopModule, Target,
)


class ProcessExecfnTests(unittest.TestCase):
    def frame(self, name, random=None, image=None):
        stores = {}
        current = [None]

        def mov(buf, reg, value):
            current[0] = value

        def store(buf, address, reg):
            stores[address] = current[0]

        with patch.object(native, "_emit_mov_r64_imm64", mov), \
             patch.object(native, "_emit_mov_abs32_store", store):
            native._emit_linux_process_start(["prog"], ["K=V"], True, random, image, name)
        base = native.MANTLEOS_STACK_TOP - 4096
        data = bytearray(4096)
        for address, value in stores.items():
            struct.pack_into("<Q", data, address - base, value)
        return base, data

    def test_name_and_auxiliary_composition(self):
        base, data = self.frame("/bin/example", bytes(range(16)), (1, 56, 3, 4))
        words = struct.unpack_from("<22Q", data)
        self.assertEqual(words[5:15], (6, 4096, 3, 1, 4, 56, 5, 3, 9, 4))
        self.assertEqual(words[15], 25)
        self.assertEqual(words[17], 31)
        self.assertEqual(words[19:21], (0, 0))
        offset = words[18] - base
        self.assertEqual(data[offset:offset + 13], b"/bin/example\0")
        offset = words[16] - base
        self.assertEqual(data[offset:offset + 16], bytes(range(16)))
        base, data = self.frame("x" * 64)
        words = struct.unpack_from("<11Q", data)
        self.assertEqual(words[7], 31)
        self.assertEqual(data[words[8] - base:words[8] - base + 65], b"x" * 64 + b"\0")
        self.assertEqual(words[9:11], (0, 0))

    def test_invalid_values_and_modes_fail_closed(self):
        for name in ("", "x\0y", "é", "x" * 65, b"prog", 1, True):
            with self.subTest(name=name), self.assertRaises(native.MaterializeError):
                self.frame(name)
        with self.assertRaises(native.MaterializeError):
            native._emit_linux_process_start(["prog"], execfn="prog")
        fn = MicroopFn(name="start", microops=[Microop(MicroopKind.RET, [])])
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))])
        for options in ({"process_execfn": "prog"},
                        {"process_execfn": "prog", "process_argv": ["prog"]},
                        {"process_execfn": "prog", "process_argv": ["prog"],
                         "process_auxv": True, "os_profile": "linux"}):
            with self.subTest(options=options), self.assertRaises(native.MaterializeError):
                native.materialize_crate_to_elf64(crate, "start", **options)
