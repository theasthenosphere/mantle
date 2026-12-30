"""Check all branch conditions after UCOMISD against its architectural flags."""
import platform
import struct
import unittest

from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import (
    _run_materialized_native,
)


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


def x(i):
    return O.reg(PhysReg(RegClass.XMM, i))


def bits(value):
    return struct.unpack("<q", struct.pack("<d", value))[0]


def expected_conditions(z, c, p):
    # SF=OF=0 after UCOMISD. Codes follow the constants in microop.py.
    return (z, not z, False, not z, z, True, z, not z,
            not z and not c, c, not c, c or z, p, not p, False, True)


class FcmpFlagsTests(unittest.TestCase):
    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_all_conditions_match_ucomisd_and_native(self):
        cases = (
            ("less", bits(-2.0), bits(1.0), (False, True, False)),
            ("greater", bits(1.0), bits(-2.0), (False, False, False)),
            ("equal", bits(2.0), bits(2.0), (True, False, False)),
            ("signed-zero", bits(-0.0), bits(0.0), (True, False, False)),
            ("infinity", bits(float("-inf")), bits(float("inf")), (False, True, False)),
            ("left-qnan", 0x7ff8000000000001, bits(1.0), (True, True, True)),
            ("right-snan", bits(1.0), 0x7ff0000000000001, (True, True, True)),
            ("both-nan", 0x7ff8000000000001, -0x000fffffffffffff, (True, True, True)),
        )
        for xmm in (False, True):
            prefix = ([Microop(K.MOVQ_TO_XMM, [x(0), g(7)]),
                       Microop(K.MOVQ_TO_XMM, [x(15), g(6)]),
                       Microop(K.FCMP, [x(0), x(15)])] if xmm else
                      [Microop(K.MOV_R, [g(16), g(7)]),
                       Microop(K.MOV_R, [g(19), g(6)]),
                       Microop(K.FCMP, [g(16), g(19)])])
            for cc in range(16):
                n = len(prefix)
                ops = prefix + [
                    Microop(K.BR_IF, [O.label(n + 3), O.cond(cc)]),
                    Microop(K.LOAD_IMM, [g(0), O.imm(0)]), Microop(K.RET, []),
                    Microop(K.LOAD_IMM, [g(0), O.imm(1)]), Microop(K.RET, []),
                ]
                crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                    MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                                 data_segment=DataSegment(data=b""))])
                for name, a, b, flags in cases:
                    with self.subTest(xmm=xmm, cc=cc, case=name):
                        expected = int(expected_conditions(*flags)[cc])
                        args = [a, b]
                        self.assertEqual(MicroopInterpreter().run(crate, entry="f", args=args), expected)
                        self.assertEqual(_run_materialized_native(crate, "f", args), expected)
