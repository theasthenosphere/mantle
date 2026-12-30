"""Contract tests for explicit, caller-supplied AT_RANDOM bytes."""
import struct
import unittest
from unittest.mock import patch

from ubeloer_primitives.self_compiler.mom import native_materialize as native
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind, MicroopModule, Target,
)


class ProcessRandomTests(unittest.TestCase):
    def frame(self, argv, env, random_value):
        stores = {}
        current = [None]

        def mov(buf, reg, value):
            current[0] = value

        def store(buf, address, reg):
            stores[address] = current[0]

        with patch.object(native, "_emit_mov_r64_imm64", mov), \
             patch.object(native, "_emit_mov_abs32_store", store):
            native._emit_linux_process_start(argv, env, True, random_value)
        base = native.MANTLEOS_STACK_TOP - 4096
        data = bytearray(4096)
        for address, value in stores.items():
            struct.pack_into("<Q", data, address - base, value)
        return base, data

    def test_vector_and_random_at_bounds(self):
        argv = ["a" * 64] * 8
        env = [f"K{i}=" + "v" * 61 for i in range(8)]
        random_value = bytes(range(16))
        base, data = self.frame(argv, env, random_value)
        words = struct.unpack_from("<27Q", data)
        self.assertEqual(words[18:25], (0, 6, 4096, 25, words[22], 0, 0))
        offset = words[22] - base
        self.assertEqual(offset % 8, 0)
        self.assertEqual(data[offset:offset + 16], random_value)
        for pointer, expected in zip(words[1:9] + words[10:18], argv + env):
            start = pointer - base
            self.assertEqual(data[start:start + len(expected) + 1], expected.encode() + b"\0")

    def test_invalid_values_fail_closed(self):
        for value in (b"", b"a" * 15, b"a" * 17, bytearray(16), "a" * 16, 0, True):
            with self.subTest(value=value), self.assertRaises(native.MaterializeError):
                native._emit_linux_process_start(["prog"], [], True, value)
        with self.assertRaises(native.MaterializeError):
            native._emit_linux_process_start(["prog"], [], False, bytes(16))

    def test_public_api_requires_process_and_auxv(self):
        fn = MicroopFn(name="start", microops=[Microop(MicroopKind.RET, [])])
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))])
        for options in ({"process_random": bytes(16)},
                        {"process_random": bytes(16), "process_argv": ["prog"]},
                        {"process_random": bytes(16), "process_argv": ["prog"],
                         "process_auxv": True, "os_profile": "linux"}):
            with self.subTest(options=options), self.assertRaises(native.MaterializeError):
                native.materialize_crate_to_elf64(crate, "start", **options)
