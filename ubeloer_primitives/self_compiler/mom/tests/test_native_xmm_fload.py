"""Check XMM FLOAD bit preservation and live GPR/flags on native x86-64."""
import platform
import struct
import unittest

from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import (
    CC_EQ, DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


def signed(bits):
    return bits - (1 << 64) if bits >> 63 else bits


@unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
class XmmFloadTests(unittest.TestCase):
    def test_bits_rax_and_flags_survive(self):
        patterns = (0, 0x8000000000000000, 0x3ff8000000000000,
                    0x7ff0000000001234, 0xfff8000000005678)
        data = b"pad" + b"".join(struct.pack("<Q", p) for p in patterns)
        for xmm in (0, 8, 15):
            dest = O.reg(PhysReg(RegClass.XMM, xmm))
            for i, pattern in enumerate(patterns):
                for read_xmm in (False, True):
                    read = Microop(K.MOVQ_FROM_XMM, [g(0), dest]) if read_xmm else Microop(K.MOV_R, [g(0), g(0)])
                    ops = [Microop(K.MOV_R, [g(0), g(7)]), Microop(K.CMP_R, [g(6), O.imm(0)]),
                           Microop(K.FLOAD, [dest, O.data_ref(3 + 8 * i)]),
                           Microop(K.BR_IF, [O.label(6), O.cond(CC_EQ)]),
                           Microop(K.LOAD_IMM, [g(0), O.imm(123)]), Microop(K.RET, []),
                           read, Microop(K.RET, [])]
                    program = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                                      data_segment=DataSegment(data=data, data_base=0x100002000))])
                    for flag in (0, 1):
                        expected = (signed(pattern) if read_xmm else 0x123456789abcdef) if flag == 0 else 123
                        args = [0x123456789abcdef, flag]
                        with self.subTest(xmm=xmm, bits=hex(pattern), read_xmm=read_xmm, flag=flag):
                            self.assertEqual(MicroopInterpreter().run(program, entry="f", args=args), expected)
                            self.assertEqual(_run_materialized_native(program, "f", args), expected)
