"""Linux startup constant encoding and native ELF execution."""
import platform
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from mantle_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from mantle_primitives.self_compiler.mom.native_materialize import (
    MaterializeError, _emit_start_constant, materialize_crate_to_elf64,
)


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


def crate(reg=7):
    fn = MicroopFn(name="f", microops=[
        Microop(K.MOV_R, [g(0), g(reg)]), Microop(K.RET, [])])
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))])


def execute(image):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "program"
        path.write_bytes(image)
        path.chmod(0o700)
        return subprocess.run([str(path)], capture_output=True, check=True).stdout


class StartConstantsTests(unittest.TestCase):
    def test_encodings(self):
        for reg in (0, 7, 8, 9):
            for value in (-129, -128, -1, 0, 1, 127, 128, 0xffffffff, 0x8000000000000000):
                b = bytearray()
                _emit_start_constant(b, reg, value, True)
                if -128 <= value <= 127:
                    self.assertEqual(b, bytes([0x6a, value & 255]) +
                                     (bytes([0x41]) if reg >= 8 else b"") + bytes([0x58 + (reg & 7)]))
                else:
                    old = bytearray()
                    _emit_start_constant(old, reg, value, False)
                    self.assertEqual(b, old)

    def test_validation(self):
        with self.assertRaises(MaterializeError):
            materialize_crate_to_elf64(crate(), "f", compact_start_constants=1)
        with self.assertRaises(MaterializeError):
            materialize_crate_to_elf64(crate(), "f", os_profile="mantleos", compact_start_constants=True)
        c = crate()
        c.target = Target.X86_64Windows
        with self.assertRaises(MaterializeError):
            materialize_crate_to_elf64(c, "f", compact_start_constants=True)

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64 required")
    def test_stack_arguments(self):
        c = crate()
        c.modules[0].functions[0].microops = [
            Microop(K.LOAD_R, [g(0), O.mem(PhysReg(RegClass.GPR, 4), 16), O.imm(8)]),
            Microop(K.RET, []),
        ]
        args = [1, 2, 3, 4, 5, 6, 7, -128]
        for compact in (False, True):
            image = materialize_crate_to_elf64(c, "f", args, compact_start_constants=compact)
            self.assertEqual(execute(image), struct.pack("<q", -128))

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64 required")
    def test_native_arguments_and_sizes(self):
        for reg in (7, 6, 2, 1, 8, 9):
            for values in ((-128, -1, 0, 1, 126, 127),
                           (-129, 128, 0xffffffff, -(1 << 63), (1 << 63) - 1, 256),
                           (1, 2, 3, 4, 5, 6, 7, 8)):
                c = crate(reg)
                old = materialize_crate_to_elf64(c, "f", list(values))
                new = materialize_crate_to_elf64(c, "f", list(values), compact_start_constants=True)
                expected = struct.pack("<Q", values[(7, 6, 2, 1, 8, 9).index(reg)] & ((1 << 64) - 1))
                self.assertEqual(execute(old), expected)
                self.assertEqual(execute(new), expected)
                self.assertLessEqual(len(new), len(old))
                self.assertEqual(old, materialize_crate_to_elf64(c, "f", list(values), compact_start_constants=False))

    def test_size_report(self):
        for args in ([], [0], [1, 2, 3, 4, 5, 6], [-128, -1, 0, 1, 127, 128], [1 << 40]):
            old = materialize_crate_to_elf64(crate(), "f", args)
            new = materialize_crate_to_elf64(crate(), "f", args, compact_start_constants=True)
            print(f"args={args!r} baseline={len(old)} optimized={len(new)} saved={len(old)-len(new)}")


if __name__ == "__main__":
    unittest.main()
