"""Check GPR binary64 operations against the native SSE2 lowering."""
import platform
import struct
import unittest

from ubeloer_primitives.self_compiler.codegen.bytecode import Instruction, Opcode
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter, MicroopRuntimeError
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K, MicroopModule,
    Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native
from ubeloer_primitives.self_compiler.mom.opcode_to_microop import OpcodeMapContext, map_instruction


def g(index):
    return O.reg(PhysReg(RegClass.GPR, index))


def x(index):
    return O.reg(PhysReg(RegClass.XMM, index))


def crate(ops):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                      data_segment=DataSegment(data=b""))])


class GprFloatInterpreterTests(unittest.TestCase):
    def test_bytecode_lowered_gpr_arithmetic(self):
        bits = lambda f: struct.unpack("<q", struct.pack("<d", f))[0]
        ctx = OpcodeMapContext(vreg_map={1: PhysReg(RegClass.GPR, 16),
                                         2: PhysReg(RegClass.GPR, 19),
                                         3: PhysReg(RegClass.GPR, 18)},
                               const_offsets={}, label_map={}, fn_names={})
        for opcode, expected in ((Opcode.FADD, 8.5), (Opcode.FSUB, 4.5),
                                 (Opcode.FMUL, 13.0), (Opcode.FDIV, 3.25)):
            ops = [Microop(K.MOV_R, [g(16), g(7)]), Microop(K.MOV_R, [g(19), g(6)]),
                   *map_instruction(Instruction(opcode, (3, 1, 2)), ctx),
                   Microop(K.MOV_R, [g(0), g(18)]), Microop(K.RET, [])]
            with self.subTest(opcode=opcode):
                self.assertEqual(MicroopInterpreter().run(crate(ops), "f", [bits(6.5), bits(2.0)]), bits(expected))

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_native_bit_parity(self):
        # Signed zeros, subnormals, infinities, and both quiet and signaling
        # NaNs with distinct signs and payloads exercise the SSE2 edge cases.
        pairs = [
            (0x401A000000000000, 0x4000000000000000),
            (0x8000000000000000, 0), (0, 0x8000000000000000),
            (1, 0x8000000000000001), (0x7FEFFFFFFFFFFFFF, 0x4000000000000000),
            (0x7FF0000000000000, 0xFFF0000000000000),
            (0x7FF0000000000000, 0x7FF0000000000000),
            (0x7FF0000000000000, 0), (0, 0), (0xBFF0000000000000, 0),
            (0x7FF8000000000011, 0xFFF8000000000022),
            (0x7FF0000000000011, 0x7FF8000000000022),
            (0x7FF8000000000011, 0x7FF0000000000022),
            (0x3FF0000000000000, 0xFFF0000000000022),
        ]
        signed = lambda n: n - (1 << 64) if n >> 63 else n
        mask = (1 << 64) - 1
        for kind in (K.FMOV, K.FADD, K.FSUB, K.FMUL, K.FDIV):
            for dst, src in ((7, 6), (16, 20)):
                prefix = [] if dst == 7 else [Microop(K.MOV_R, [g(dst), g(7)]),
                                               Microop(K.MOV_R, [g(src), g(6)])]
                program = crate(prefix + [Microop(kind, [g(dst), g(src)]),
                                          Microop(K.MOV_R, [g(0), g(dst)]), Microop(K.RET, [])])
                for a, b in pairs:
                    with self.subTest(kind=kind, dst=dst, a=hex(a), b=hex(b)):
                        args = [signed(a), signed(b)]
                        actual = MicroopInterpreter().run(program, "f", args) & mask
                        expected = _run_materialized_native(program, "f", args) & mask
                        self.assertEqual(actual, expected)

    def test_same_register_and_mixed_class(self):
        program = crate([Microop(K.FSUB, [g(7), g(7)]), Microop(K.MOV_R, [g(0), g(7)]),
                         Microop(K.RET, [])])
        self.assertEqual(MicroopInterpreter().run(program, "f", [0x401A000000000000]), 0)
        for kind in (K.FMOV, K.FADD, K.FSUB, K.FMUL, K.FDIV):
            for operands in ([g(7), x(0)], [x(0), g(7)]):
                with self.subTest(kind=kind, operands=operands), self.assertRaises(MicroopRuntimeError):
                    MicroopInterpreter().run(crate([Microop(kind, operands), Microop(K.RET, [])]), "f")


if __name__ == "__main__":
    unittest.main()
