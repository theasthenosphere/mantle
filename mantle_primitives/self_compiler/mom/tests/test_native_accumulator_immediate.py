"""Accumulator immediate encoding and Linux execution checks."""
import platform
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from mantle_primitives.self_compiler.mom import native_materialize as native
from mantle_primitives.self_compiler.mom.microop import (
    Microop, MicroopCrate, MicroopFn, MicroopKind as K, MicroopModule,
    Operand as O, PhysReg, RegClass, Target,
)


def accumulator_program(kind, immediate):
    rax = O.reg(PhysReg(RegClass.GPR, 0))
    ops = [Microop(K.MOV_R, [rax, O.imm(0x123456789ABCDEF0)]),
           Microop(kind, [rax, O.imm(immediate)]), Microop(K.RET, [])]
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)])])


def execute(image):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "program"
        path.write_bytes(image)
        path.chmod(0o700)
        result = subprocess.run([str(path)], capture_output=True, check=True)
        return struct.unpack("<Q", result.stdout)[0]


class AccumulatorImmediateTests(unittest.TestCase):
    def test_encoding_boundaries(self):
        for ext, opcode in ((0, 0x05), (1, 0x0D), (4, 0x25), (5, 0x2D), (6, 0x35), (7, 0x3D)):
            for imm in (-2147483648, -129, 128, 2147483647):
                with self.subTest(ext=ext, imm=imm):
                    buf = bytearray()
                    native._encode_alu_ri_with_layout(buf, ext, 0, imm)
                    self.assertEqual(buf, bytes((0x48, opcode)) + struct.pack("<i", imm))
                    other = bytearray()
                    native._encode_alu_ri_with_layout(other, ext, 1, imm)
                    self.assertEqual(len(other), 7)
            for imm in (-128, 0, 127):
                buf = bytearray()
                native._encode_alu_ri_with_layout(buf, ext, 0, imm)
                self.assertEqual(buf[:3], bytes((0x48, 0x83, 0xC0 | (ext << 3))))
                self.assertEqual(len(buf), 4)

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64", "requires Linux x86-64")
    def test_native_arithmetic(self):
        mask = (1 << 64) - 1
        start = 0x123456789ABCDEF0
        operations = ((K.ADD_R, lambda a, b: a + b),
                      (K.SUB_R, lambda a, b: a - b),
                      (K.AND_R, lambda a, b: a & b),
                      (K.OR_R, lambda a, b: a | b),
                      (K.XOR_R, lambda a, b: a ^ b))
        for kind, operation in operations:
            for imm in (-2147483648, -129, -128, 127, 128, 2147483647):
                with self.subTest(kind=kind, imm=imm):
                    image = native.materialize_crate_to_elf64(accumulator_program(kind, imm), "f")
                    self.assertEqual(execute(image), operation(start, imm) & mask)


if __name__ == "__main__":
    unittest.main()
