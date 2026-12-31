"""Linux PT_LOAD zero-tail serialization and execution checks."""
import platform
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    MaterializeError, materialize_crate_to_elf64,
)


def g(index):
    return O.reg(PhysReg(RegClass.GPR, index))


def program(data, offset=0, write=False):
    ops = []
    if write:
        # Address the data through an immediate and use an ordinary memory store.
        ops.extend([Microop(K.LOAD_IMM, [g(16), O.imm(0x20000000 + offset)]),
                    Microop(K.STORE_R, [O.mem(PhysReg(RegClass.GPR, 16), 0), g(7)])])
    ops.extend([Microop(K.LOAD_CONST_REF, [g(0), O.data_ref(offset)]), Microop(K.RET, [])])
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                      data_segment=DataSegment(data=data))])


def loads(image):
    phoff = struct.unpack_from("<Q", image, 32)[0]
    size, count = struct.unpack_from("<HH", image, 54)
    return [p for i in range(count)
            if (p := struct.unpack_from("<IIQQQQQQ", image, phoff + size * i))[0] == 1]


def execute(image):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "program"
        path.write_bytes(image)
        path.chmod(0o700)
        return subprocess.run([str(path)], capture_output=True, check=True).stdout


class ZeroDataTailTests(unittest.TestCase):
    def test_segment_sizes_and_unchanged_code(self):
        for data in (b"", bytes(16), b"abc" + bytes(8192), b"abc\0z", bytes(4096) + b"x" + bytes(7)):
            with self.subTest(length=len(data)):
                c = program(data)
                if len(data) < 8:
                    c.modules[0].functions[0].microops = [Microop(K.RET, [])]
                baseline = materialize_crate_to_elf64(c, "f")
                optimized = materialize_crate_to_elf64(c, "f", omit_zero_data_tail=True)
                old, new = loads(baseline), loads(optimized)
                self.assertEqual(len(old), len(new))
                self.assertEqual(old[0], new[0])
                if data:
                    a, b = old[1], new[1]
                    self.assertEqual(a[:5], b[:5])
                    self.assertEqual(a[6:], b[6:])
                    self.assertEqual(b[5], len(data.rstrip(b"\0")))
                    self.assertEqual(len(baseline) - len(optimized), a[5] - b[5])
                    phnum = struct.unpack_from("<H", baseline, 56)[0]
                    self.assertEqual(baseline[64 + 56 * phnum:a[2]], optimized[64 + 56 * phnum:b[2]])
                else:
                    self.assertEqual(baseline, optimized)

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "requires Linux x86-64")
    def test_native_reads_and_writes(self):
        for data, offset in ((bytes(16), 0), (b"abcdefgh" + bytes(8192), 8192),
                             (b"abcdefg" + bytes(17), 0), (b"abcdefghi", 1)):
            for write in (False, True):
                with self.subTest(length=len(data), offset=offset, write=write):
                    c = program(data, offset, write)
                    baseline = materialize_crate_to_elf64(c, "f", [0x123456789abcdef])
                    optimized = materialize_crate_to_elf64(c, "f", [0x123456789abcdef], omit_zero_data_tail=True)
                    expected = (0x123456789abcdef).to_bytes(8, "little") if write else data[offset:offset+8]
                    self.assertEqual(execute(baseline), expected)
                    self.assertEqual(execute(optimized), expected)

    def test_opt_in_validation(self):
        c = program(bytes(8))
        with self.assertRaises(MaterializeError):
            materialize_crate_to_elf64(c, "f", omit_zero_data_tail=1)
        with self.assertRaises(MaterializeError):
            materialize_crate_to_elf64(c, "f", os_profile="mantleos", omit_zero_data_tail=True)

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "requires Linux x86-64")
    def test_static_initializers_and_writes(self):
        c = program(bytes(16))
        mod = c.modules[0]
        mod.bss_symbols = ["first", "second"]
        mod.bss_inits = [23, 0]
        mod.functions[0].microops = [
            Microop(K.STORE_EXTERN, [O.sym_ref("second"), g(7)]),
            Microop(K.LOAD_EXTERN, [g(0), O.sym_ref("second")]), Microop(K.RET, [])]
        for opt in (False, True):
            image = materialize_crate_to_elf64(c, "f", [123], omit_zero_data_tail=opt)
            self.assertEqual(execute(image), (123).to_bytes(8, "little"))
            self.assertEqual(loads(image)[1][5:7], (17 if opt else 32, 32))

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "requires Linux x86-64")
    def test_unaligned_data_base(self):
        for data in (bytes(8192), b"abcdefgh" + bytes(8184)):
            c = program(data, 4096)
            c.modules[0].data_segment.data_base = 0x20000123
            for opt in (False, True):
                image = materialize_crate_to_elf64(c, "f", omit_zero_data_tail=opt)
                segment = loads(image)[1]
                self.assertEqual(segment[2] % 4096, segment[3] % 4096)
                self.assertEqual(execute(image), bytes(8))


if __name__ == "__main__":
    unittest.main()
