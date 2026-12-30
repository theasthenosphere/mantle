"""Check GPR bitwise MINSD/MAXSD selection against native SSE and the oracle."""
import platform
import struct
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


def signed(bits):
    return bits - (1 << 64) if bits >> 63 else bits


def select(kind, a, b):
    mag = (1 << 63) - 1
    if (a & mag) > 0x7ff0000000000000 or (b & mag) > 0x7ff0000000000000:
        return b
    x = struct.unpack("<d", struct.pack("<Q", a))[0]
    y = struct.unpack("<d", struct.pack("<Q", b))[0]
    return a if (x > y if kind == K.FMAX else x < y) else b


def crate(ops):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                      data_segment=DataSegment(data=b""))])


class GprMinmaxTests(unittest.TestCase):
    def test_invalid_operands_reject(self):
        x = O.reg(PhysReg(RegClass.XMM, 0))
        for kind in (K.FMAX, K.FMIN):
            for operands in ([], [g(0)], [g(0), x], [x, g(0)], [g(21), g(0)], [g(0), O.imm(0)]):
                ops = [Microop(kind, operands), Microop(K.RET, [])]
                for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                    with self.subTest(kind=kind, operands=operands, layout=layout), self.assertRaises(MaterializeError):
                        _encode_function(MicroopFn(name="f", microops=ops), {}, layout)
                with self.subTest(kind=kind, operands=operands), self.assertRaises(MicroopRuntimeError):
                    MicroopInterpreter().run(crate(ops), entry="f", args=[])

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_bitwise_selection_and_flags(self):
        values = (0, 0x8000000000000000, 0x3ff0000000000000, 0xc000000000000000,
                  0x7ff0000000000000, 0xfff0000000000000, 0x7ff0000000001234,
                  0xfff8000000005678)
        for kind in (K.FMAX, K.FMIN):
            ops = [Microop(K.MOV_R, [g(16), g(7)]), Microop(K.MOV_R, [g(19), g(6)]),
                   Microop(K.CMP_R, [g(2), O.imm(0)]), Microop(kind, [g(16), g(19)]),
                   Microop(K.BR_IF, [O.label(7), O.cond(CC_EQ)]),
                   Microop(K.LOAD_IMM, [g(0), O.imm(123)]), Microop(K.RET, []),
                   Microop(K.MOV_R, [g(0), g(16)]), Microop(K.RET, [])]
            program = crate(ops)
            for a in values:
                for b in values:
                    args = [signed(a), signed(b), 0]
                    expected = signed(select(kind, a, b))
                    with self.subTest(kind=kind, a=hex(a), b=hex(b)):
                        self.assertEqual(MicroopInterpreter().run(program, entry="f", args=args), expected)
                        self.assertEqual(_run_materialized_native(program, "f", args), expected)
            args = [signed(values[6]), signed(values[1]), 1]
            self.assertEqual(MicroopInterpreter().run(program, entry="f", args=args), 123)
            self.assertEqual(_run_materialized_native(program, "f", args), 123)
