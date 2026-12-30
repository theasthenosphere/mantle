"""Generated ELF header metadata for the bounded Linux process entry."""
import struct
import unittest
from unittest.mock import patch

from ubeloer_primitives.self_compiler.mom import native_materialize as native
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind, MicroopModule, Target,
)


class ProcessImageAuxvTests(unittest.TestCase):
    def crate(self, data=b""):
        fn = MicroopFn(name="start", microops=[Microop(MicroopKind.RET, [])])
        return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[fn], data_segment=DataSegment(
                data=data, data_base=0x04100000 if data else None))])

    def test_metadata_matches_generated_header(self):
        for data in (b"", b"12345678"):
            with self.subTest(data=data), patch.object(
                native, "_emit_linux_process_start", wraps=native._emit_linux_process_start
            ) as emit:
                image = native.materialize_crate_to_elf64(
                    self.crate(data), "start", os_profile="mantleos",
                    process_argv=["prog"], process_auxv=True, process_image_auxv=True)
                header = struct.unpack_from("<16sHHIQQQIHHHHHH", image)
                phoff, entry, phent, phnum = header[5], header[4], header[9], header[10]
                self.assertEqual(emit.call_args.args[-1],
                                 (native.MANTLEOS_CODE_VADDR + phoff, phent, phnum, entry))
                self.assertEqual(phnum, 4 if data else 3)

    def test_frame_entries_and_random_coexist(self):
        stores, current = {}, [None]
        def mov(buf, reg, value):
            current[0] = value
        def store(buf, address, reg):
            stores[address] = current[0]
        with patch.object(native, "_emit_mov_r64_imm64", mov), patch.object(
            native, "_emit_mov_abs32_store", store
        ):
            native._emit_linux_process_start(["prog"], [], True, bytes(range(16)), (123, 56, 3, 456))
        base = native.MANTLEOS_STACK_TOP - 4096
        frame = bytearray(4096)
        for address, value in stores.items():
            struct.pack_into("<Q", frame, address - base, value)
        self.assertEqual(struct.unpack_from("<12Q", frame, 32),
                         (6, 4096, 3, 123, 4, 56, 5, 3, 9, 456, 25, base + 152))
        self.assertEqual(struct.unpack_from("<QQ", frame, 128), (0, 0))
        self.assertEqual(frame[152:168], bytes(range(16)))

    def test_invalid_options_and_legacy_default(self):
        for options in ({"process_image_auxv": True},
                        {"process_image_auxv": 1},
                        {"process_image_auxv": True, "process_argv": ["prog"]}):
            with self.subTest(options=options), self.assertRaises(native.MaterializeError):
                native.materialize_crate_to_elf64(self.crate(), "start", **options)
        args = dict(os_profile="mantleos", process_argv=["prog"], process_auxv=True)
        self.assertEqual(native.materialize_crate_to_elf64(self.crate(), "start", **args),
                         native.materialize_crate_to_elf64(self.crate(), "start",
                                                          process_image_auxv=False, **args))
