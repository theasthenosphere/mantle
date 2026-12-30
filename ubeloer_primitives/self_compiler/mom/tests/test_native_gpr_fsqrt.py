"""Bitwise differential checks for GPR binary64 square root."""
import math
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


def reference(bits):
    mag = bits & ((1 << 63) - 1)
    if mag > 0x7ff0000000000000:
        return bits | 0x0008000000000000
    if bits >> 63 and mag:
        return 0xfff8000000000000
    val = struct.unpack("<d", struct.pack("<Q", bits))[0]
    return struct.unpack("<Q", struct.pack("<d", math.sqrt(val)))[0]


def crate(ops):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                      data_segment=DataSegment(data=b""))])


class GprSqrtTests(unittest.TestCase):
    def test_invalid_operands_reject(self):
        x = O.reg(PhysReg(RegClass.XMM, 0))
        for operands in ([], [g(0)], [g(0), x], [x, g(0)], [g(21), g(0)], [g(0), O.imm(0)]):
            ops = [Microop(K.FSQRT, operands), Microop(K.RET, [])]
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(operands=operands, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(MicroopFn(name="f", microops=ops), {}, layout)
            with self.subTest(operands=operands), self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(crate(ops), entry="f", args=[])

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_bitwise_sqrt_and_live_flags(self):
        cases = (0, 0x8000000000000000, 0x3ff0000000000000, 0x4000000000000000,
                 1, 0xc010000000000000, 0x7ff0000000000000, 0xfff0000000000000,
                 0x7ff0000000001234, 0xfff8000000005678)
        for dst in (16, 19):
            ops = [Microop(K.MOV_R, [g(16), g(7)]), Microop(K.CMP_R, [g(6), O.imm(0)]),
                   Microop(K.FSQRT, [g(dst), g(16)]), Microop(K.BR_IF, [O.label(6), O.cond(CC_EQ)]),
                   Microop(K.LOAD_IMM, [g(0), O.imm(123)]), Microop(K.RET, []),
                   Microop(K.MOV_R, [g(0), g(dst)]), Microop(K.RET, [])]
            program = crate(ops)
            for bits in cases:
                for flag, expected in ((0, signed(reference(bits))), (1, 123)):
                    args = [signed(bits), flag]
                    with self.subTest(dst=dst, bits=hex(bits), flag=flag):
                        self.assertEqual(MicroopInterpreter().run(program, entry="f", args=args), expected)
                        self.assertEqual(_run_materialized_native(program, "f", args), expected)
