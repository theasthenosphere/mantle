"""Bitwise differential checks for scalar binary64 negation lowering."""
import platform
import unittest

from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import (
    CC_EQ, DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    MaterializeError, _encode_function, _LINUX_LAYOUT, _MANTLEOS_LAYOUT,
)
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


def x(i):
    return O.reg(PhysReg(RegClass.XMM, i))


def crate(ops):
    fn = MicroopFn(name="neg", microops=ops)
    return MicroopCrate(name="neg", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
    ])


@unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
class NativeFnegTests(unittest.TestCase):
    def test_binary64_bits_and_live_flags(self):
        # XMM registers and RAX are independently live across FNEG.
        for idx in (0, 7, 8, 15):
            ops = [
                Microop(K.MOVQ_TO_XMM, [x(idx), g(7)]),
                Microop(K.MOV_R, [g(0), g(6)]),
                Microop(K.CMP_R, [g(6), O.imm(0)]),
                Microop(K.FNEG, [x(idx)]),
                Microop(K.BR_IF, [O.label(7), O.cond(CC_EQ)]),
                Microop(K.MOVQ_FROM_XMM, [g(0), x(idx)]),
                Microop(K.RET, []),
                Microop(K.RET, []),
            ]
            program = crate(ops)
            for bits in (0, -0x8000000000000000, 0x3ff0000000000000,
                         -0x4000000000000000, 0x7ff0000000000000,
                         0x7ff8000000001234):
                for flag in (0, 19):
                    with self.subTest(idx=idx, bits=bits, flag=flag):
                        expected = MicroopInterpreter().run(program, "neg", [bits, flag])
                        self.assertEqual(_run_materialized_native(program, "neg", [bits, flag]), expected)

    def test_operand_validation_and_both_layouts(self):
        for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
            for ops in ([], [g(21)], [x(0), x(1)]):
                fn = MicroopFn(name="bad", microops=[Microop(K.FNEG, ops)])
                with self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout)
            fn = MicroopFn(name="ok", microops=[Microop(K.FNEG, [x(15)]), Microop(K.RET, [])])
            code, _ = _encode_function(fn, {}, layout)
            self.assertTrue(code.endswith(b"\xc3"))


if __name__ == "__main__":
    unittest.main()
