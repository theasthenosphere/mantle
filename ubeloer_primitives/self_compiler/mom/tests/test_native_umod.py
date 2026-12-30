"""Verify unsigned remainder bytecode lowering against native execution."""
import platform
import unittest

from ubeloer_primitives.self_compiler.codegen.bytecode import Instruction, Opcode
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter, MicroopRuntimeError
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


def crate(ops):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                      data_segment=DataSegment(data=b""))])


class NativeUnsignedRemainderTests(unittest.TestCase):
    def test_invalid_operands_rejected(self):
        for operands in ([], [g(0)], [g(0), O.imm(3)], [O.imm(0), g(1)],
                         [g(21), g(1)], [g(0), g(1), g(2)]):
            fn = MicroopFn(name="bad", microops=[Microop(K.UMOD_R, operands), Microop(K.RET, [])])
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(operands=operands, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout)
            with self.subTest(operands=operands), self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(crate(fn.microops), entry="f", args=[])

    def test_interpreter_zero_divisor_rejected(self):
        c = crate([Microop(K.UMOD_R, [g(7), g(6)]), Microop(K.RET, [])])
        with self.assertRaises(MicroopRuntimeError):
            MicroopInterpreter().run(c, entry="f", args=[1, 0])

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_bytecode_lowering_native_parity(self):
        # RAX/RDX inputs exercise the anti-clobber sequence. Virtual GPRs
        # exercise scratch mapping. Branches observe flags from before UMOD.
        for lhs, rhs in ((16, 19), (0, 2), (2, 0), (16, 0), (19, 2), (10, 0), (10, 2)):
            ctx = OpcodeMapContext(
                vreg_map={1: PhysReg(RegClass.GPR, lhs), 2: PhysReg(RegClass.GPR, rhs),
                          3: PhysReg(RegClass.GPR, 18)},
                const_offsets={}, label_map={}, fn_names={})
            lowered = map_instruction(Instruction(Opcode.UMOD, (3, 1, 2)), ctx)
            ops = [Microop(K.MOV_R, [g(lhs), g(7)]), Microop(K.MOV_R, [g(rhs), g(6)]),
                   Microop(K.CMP_R, [g(7), O.imm(0), O.imm(64)]), *lowered]
            # A taken branch returns 42; otherwise return the remainder.
            branch_idx = len(ops)
            ops.extend([Microop(K.BR_IF, [O.label(branch_idx + 3), O.cond(CC_EQ)]),
                        Microop(K.MOV_R, [g(0), g(18)]), Microop(K.RET, []),
                        Microop(K.LOAD_IMM, [g(0), O.imm(42)]), Microop(K.RET, [])])
            c = crate(ops)
            for a, b in ((0, 3), (17, 5), (-1, 3), (-1, -2), (-(1 << 63), 7),
                         ((1 << 63) - 1, -1)):
                expected = 42 if a == 0 else (a & ((1 << 64) - 1)) % (b & ((1 << 64) - 1))
                if expected >= 1 << 63:
                    expected -= 1 << 64
                with self.subTest(lhs=lhs, rhs=rhs, a=a, b=b):
                    self.assertEqual(MicroopInterpreter().run(c, entry="f", args=[a, b]), expected)
                    self.assertEqual(_run_materialized_native(c, "f", [a, b]), expected)
