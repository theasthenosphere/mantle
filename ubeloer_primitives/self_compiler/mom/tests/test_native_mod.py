"""Compare native signed floor remainder with the MOM interpreter."""
import platform
import unittest

from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter, MicroopRuntimeError
from ubeloer_primitives.self_compiler.mom.microop import (
    CC_EQ, DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _encode_function, MaterializeError, _LINUX_LAYOUT, _MANTLEOS_LAYOUT,
)
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


def crate(ops):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                      data_segment=DataSegment(data=b""))])


class NativeModTests(unittest.TestCase):
    def test_invalid_operands_rejected(self):
        for operands in ([], [g(0)], [g(0), O.imm(2)], [g(4), g(0)], [g(0), g(4)],
                         [g(21), g(0)], [g(0), g(1), g(2)]):
            ops = [Microop(K.MOD_R, operands), Microop(K.RET, [])]
            fn = MicroopFn(name="bad", microops=ops)
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(operands=operands, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout)
            with self.subTest(operands=operands), self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(crate(ops), entry="f", args=[])

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_signed_floor_remainder_and_flags(self):
        pairs = ((7, 3), (-7, 3), (7, -3), (-7, -3), (0, 3), (7, 0),
                 (-(1 << 63), -1), (-(1 << 63), 3), ((1 << 63) - 1, -3))
        for dst, src in ((0, 2), (2, 0), (11, 2), (2, 11), (16, 19), (19, 11), (11, 16)):
            ops = [Microop(K.MOV_R, [g(dst), g(7)]), Microop(K.MOV_R, [g(src), g(6)]),
                   Microop(K.CMP_R, [g(7), O.imm(0), O.imm(64)]),
                   Microop(K.MOD_R, [g(dst), g(src)]),
                   Microop(K.BR_IF, [O.label(7), O.cond(CC_EQ)]),
                   Microop(K.MOV_R, [g(0), g(dst)]), Microop(K.RET, []),
                   Microop(K.LOAD_IMM, [g(0), O.imm(42)]), Microop(K.RET, [])]
            c = crate(ops)
            for a, b in pairs:
                expected = 42 if a == 0 else a % b if b else 0
                with self.subTest(dst=dst, src=src, a=a, b=b):
                    self.assertEqual(MicroopInterpreter().run(c, entry="f", args=[a, b]), expected)
                    self.assertEqual(_run_materialized_native(c, "f", [a, b]), expected)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_implicit_registers_preserved_and_alias(self):
        ops = [Microop(K.LOAD_IMM, [g(0), O.imm(100)]),
               Microop(K.LOAD_IMM, [g(2), O.imm(200)]),
               Microop(K.LOAD_IMM, [g(11), O.imm(300)]),
               Microop(K.MOV_R, [g(16), g(7)]),
               Microop(K.MOD_R, [g(16), g(16)]),
               Microop(K.ADD_R, [g(0), g(2)]), Microop(K.ADD_R, [g(0), g(11)]),
               Microop(K.ADD_R, [g(0), g(16)]), Microop(K.RET, [])]
        c = crate(ops)
        self.assertEqual(MicroopInterpreter().run(c, entry="f", args=[-7]), 600)
        self.assertEqual(_run_materialized_native(c, "f", [-7]), 600)
