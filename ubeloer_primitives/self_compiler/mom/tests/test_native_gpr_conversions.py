"""Real bytecode conversions checked against independent and native oracles."""
import math
import platform
import struct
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


def signed(bits):
    return bits - (1 << 64) if bits >> 63 else bits


def float_bits(value):
    return struct.unpack("<q", struct.pack("<d", value))[0]


def int_from_bits(bits):
    value = struct.unpack("<d", struct.pack("<Q", bits & ((1 << 64) - 1)))[0]
    if not math.isfinite(value) or value < -(1 << 63) or value >= (1 << 63):
        return -(1 << 63)
    return int(value)


def crate(ops):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                      data_segment=DataSegment(data=b""))])


class GprConversionTests(unittest.TestCase):
    def test_invalid_operands_reject(self):
        x = O.reg(PhysReg(RegClass.XMM, 0))
        for kind in (K.FCVT_I2F, K.FCVT_F2I):
            for operands in ([], [g(0)], [g(21), g(0)], [g(0), O.imm(1)], [x, x]):
                fn = MicroopFn(name="bad", microops=[Microop(kind, operands), Microop(K.RET, [])])
                for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                    with self.subTest(kind=kind, operands=operands, layout=layout), self.assertRaises(MaterializeError):
                        _encode_function(fn, {}, layout)
                with self.subTest(kind=kind, operands=operands), self.assertRaises(MicroopRuntimeError):
                    MicroopInterpreter().run(crate(fn.microops), entry="bad", args=[])

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_lowered_conversions_and_flags(self):
        cases = {
            Opcode.FCVT_I2F: [(v, float_bits(float(v))) for v in
                              (0, -1, (1 << 53) + 1, (1 << 63) - 1, -(1 << 63))],
            Opcode.FCVT_F2I: [(signed(b), int_from_bits(b)) for b in
                              (0, 0x8000000000000000, 0x400e000000000000, 0xc00e000000000000,
                               0x43dfffffffffffff, 0x43e0000000000000, 0xc3e0000000000000,
                               0x7ff0000000000000, 0x7ff8000000001234)],
        }
        for opcode, values in cases.items():
            for dst in (16, 19):
                ctx = OpcodeMapContext(vreg_map={1: PhysReg(RegClass.GPR, dst),
                                                 2: PhysReg(RegClass.GPR, 16)},
                                       const_offsets={}, label_map={}, fn_names={})
                lowered = map_instruction(Instruction(opcode, (1, 2)), ctx)
                self.assertEqual(len(lowered), 1)
                x0 = O.reg(PhysReg(RegClass.XMM, 0))
                ops = [Microop(K.MOV_R, [g(16), g(7)]), Microop(K.MOVQ_TO_XMM, [x0, g(6)]),
                       Microop(K.CMP_R, [g(2), O.imm(0)]), *lowered,
                       Microop(K.BR_IF, [O.label(7), O.cond(CC_EQ)]),
                       Microop(K.LOAD_IMM, [g(0), O.imm(123)]), Microop(K.RET, []),
                       Microop(K.MOV_R, [g(0), g(dst)]), Microop(K.RET, [])]
                program = crate(ops)
                for value, expected in values:
                    for flag, result in ((0, expected), (1, 123)):
                        args = [value, 0, flag]
                        with self.subTest(opcode=opcode, dst=dst, value=value, flag=flag):
                            self.assertEqual(MicroopInterpreter().run(program, entry="f", args=args), result)
                            self.assertEqual(_run_materialized_native(program, "f", args), result)
                # The bytecode conversion no longer clobbers live XMM0.
                ops[-2] = Microop(K.MOVQ_FROM_XMM, [g(0), x0])
                program = crate(ops)
                args = [values[0][0], 0x123456789abcdef, 0]
                self.assertEqual(MicroopInterpreter().run(program, entry="f", args=args), args[1])
                self.assertEqual(_run_materialized_native(program, "f", args), args[1])
