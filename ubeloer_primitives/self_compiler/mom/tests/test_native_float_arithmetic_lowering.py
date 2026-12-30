"""Exercise GPR float arithmetic through real bytecode lowering."""
import platform
import struct
import unittest

from ubeloer_primitives.self_compiler.codegen.bytecode import Instruction, Opcode
from ubeloer_primitives.self_compiler.mom.microop import (
    CC_EQ, DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _encode_function, MaterializeError, _LINUX_LAYOUT, _MANTLEOS_LAYOUT,
)
from ubeloer_primitives.self_compiler.mom.opcode_to_microop import OpcodeMapContext, map_instruction
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


def x(i):
    return O.reg(PhysReg(RegClass.XMM, i))


def bits(value):
    return struct.unpack("<q", struct.pack("<d", value))[0]


class NativeFloatArithmeticLoweringTests(unittest.TestCase):
    def test_rhs_alias_fails_before_lowering(self):
        ctx = OpcodeMapContext(vreg_map={1: PhysReg(RegClass.GPR, 16),
                                         2: PhysReg(RegClass.GPR, 19),
                                         3: PhysReg(RegClass.GPR, 19)},
                               const_offsets={}, label_map={}, fn_names={})
        for opcode in (Opcode.FADD, Opcode.FSUB, Opcode.FMUL, Opcode.FDIV):
            with self.subTest(opcode=opcode), self.assertRaisesRegex(ValueError, "aliases right operand"):
                map_instruction(Instruction(opcode, (3, 1, 2)), ctx)

    def test_invalid_operands_fail_closed(self):
        for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
            for kind in (K.FADD, K.FSUB, K.FMUL, K.FDIV):
                for operands in ([], [g(0)], [g(0), x(0)], [x(0), g(0)],
                                 [g(21), g(0)], [g(0), O.imm(1)]):
                    with self.subTest(layout=layout, kind=kind, operands=operands):
                        with self.assertRaises(MaterializeError):
                            _encode_function(MicroopFn(name="bad", microops=[Microop(kind, operands)]), {}, layout)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_lowered_arithmetic_preserves_scratch_and_flags(self):
        ctx = OpcodeMapContext(vreg_map={1: PhysReg(RegClass.GPR, 16),
                                         2: PhysReg(RegClass.GPR, 19),
                                         3: PhysReg(RegClass.GPR, 18)},
                               const_offsets={}, label_map={}, fn_names={})
        for opcode, expected in ((Opcode.FADD, 8.5), (Opcode.FSUB, 4.5),
                                 (Opcode.FMUL, 13.0), (Opcode.FDIV, 3.25)):
            lowered = map_instruction(Instruction(opcode, (3, 1, 2)), ctx)
            self.assertEqual(len(lowered), 2)
            prefix = [Microop(K.MOV_R, [g(16), g(7)]), Microop(K.MOV_R, [g(19), g(6)]),
                      Microop(K.MOVQ_TO_XMM, [x(0), g(7)]), Microop(K.MOVQ_TO_XMM, [x(1), g(6)]),
                      Microop(K.CMP_R, [g(2), O.imm(0)]), *lowered]
            for result_reg, expected_bits in ((g(18), bits(expected)), (x(0), bits(6.5)), (x(1), bits(2.0))):
                read = (Microop(K.MOVQ_FROM_XMM, [g(0), result_reg]) if result_reg.value.cls is RegClass.XMM
                        else Microop(K.MOV_R, [g(0), result_reg]))
                branch = len(prefix) + 3
                ops = prefix + [Microop(K.BR_IF, [O.label(branch), O.cond(CC_EQ)]),
                                Microop(K.LOAD_IMM, [g(0), O.imm(123)]), Microop(K.RET, []),
                                read, Microop(K.RET, [])]
                crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                    MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                                  data_segment=DataSegment(data=b""))])
                with self.subTest(opcode=opcode, reg=result_reg):
                    self.assertEqual(_run_materialized_native(crate, "f", [bits(6.5), bits(2.0), 0]), expected_bits)
                    self.assertEqual(_run_materialized_native(crate, "f", [bits(6.5), bits(2.0), 1]), 123)
