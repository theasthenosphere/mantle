"""Contract tests for the optional static Linux initial auxiliary vector."""
import struct
import unittest
from unittest.mock import patch

from ubeloer_primitives.self_compiler.mom import native_materialize as native
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind, MicroopModule, Target,
)


class ProcessAuxvTests(unittest.TestCase):
    def frame(self, argv, env, auxv):
        stores = {}
        current = [None]

        def mov(buf, reg, value):
            current[0] = value

        def store(buf, address, reg):
            stores[address] = current[0]

        with patch.object(native, "_emit_mov_r64_imm64", mov), \
             patch.object(native, "_emit_mov_abs32_store", store):
            native._emit_linux_process_start(argv, env, auxv)
        base = native.MANTLEOS_STACK_TOP - 4096
        data = bytearray(4096)
        for address, value in stores.items():
            struct.pack_into("<Q", data, address - base, value)
        return base, data

    def test_vector_and_strings_at_bounds(self):
        argv = ["a" * 64] * 8
        env = [f"K{i}=" + "v" * 61 for i in range(8)]
        base, data = self.frame(argv, env, True)
        words = struct.unpack_from("<23Q", data)
        self.assertEqual(words[0], 8)
        self.assertEqual(words[9], 0)
        self.assertEqual(words[18:23], (0, 6, 4096, 0, 0))
        for pointer, expected in zip(words[1:9] + words[10:18], argv + env):
            self.assertGreaterEqual(pointer, base)
            start = pointer - base
            self.assertEqual(data[start:start + len(expected) + 1], expected.encode() + b"\0")

    def test_default_is_unchanged_and_auxv_is_opt_in(self):
        self.assertEqual(native._emit_linux_process_start(["prog"]),
                         native._emit_linux_process_start(["prog"], [], False))
        self.assertNotEqual(native._emit_linux_process_start(["prog"], [], True),
                            native._emit_linux_process_start(["prog"], [], False))
        _, data = self.frame(["prog"], [], True)
        self.assertEqual(struct.unpack_from("<7Q", data)[2:], (0, 0, 6, 4096, 0))

    def test_invalid_auxv_fails_closed(self):
        for value in (0, 1, None, "pagesz", []):
            with self.subTest(value=value), self.assertRaises(native.MaterializeError):
                native._emit_linux_process_start(["prog"], [], value)

    def test_public_api_requires_process_mode(self):
        fn = MicroopFn(name="start", microops=[Microop(MicroopKind.RET, [])])
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))])
        for options in ({"process_auxv": True},
                        {"process_auxv": 1, "process_argv": ["prog"]},
                        {"process_auxv": True, "process_argv": ["prog"], "os_profile": "linux"}):
            with self.subTest(options=options), self.assertRaises(native.MaterializeError):
                native.materialize_crate_to_elf64(crate, "start", **options)
