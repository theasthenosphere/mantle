"""Compare real float comparison lowering with interpreter and native execution."""
import math
import operator
import platform
import struct
import unittest

from ubeloer_primitives.self_compiler.codegen.bytecode import Instruction, Opcode
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter, MicroopRuntimeError
from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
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


class NativeFcmpLoweringTests(unittest.TestCase):
    def test_invalid_operands_fail_closed(self):
        for operands in ([], [g(0)], [g(0), x(0)], [x(0), g(0)],
                         [g(21), g(0)], [g(0), O.imm(1)]):
            fn = MicroopFn(name="bad", microops=[Microop(K.FCMP, operands), Microop(K.RET, [])])
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(operands=operands, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout)
            crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))])
            with self.subTest(operands=operands), self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(crate, entry="bad", args=[])

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_lowered_comparisons_match_interpreter_and_native(self):
        ctx = OpcodeMapContext(vreg_map={1: PhysReg(RegClass.GPR, 16),
                                         2: PhysReg(RegClass.GPR, 19),
                                         3: PhysReg(RegClass.GPR, 18)},
                               const_offsets={}, label_map={}, fn_names={}, current_microop_idx=2)
        pairs = ((-2.0, 1.0), (1.0, -2.0), (1.0, 1.0), (-0.0, 0.0),
                 (math.inf, math.inf), (-math.inf, math.inf), (math.nan, 1.0), (1.0, math.nan))
        for opcode, compare in ((Opcode.FEQ, operator.eq), (Opcode.FNE, operator.ne),
                                (Opcode.FLT, operator.lt), (Opcode.FGT, operator.gt),
                                (Opcode.FLE, operator.le), (Opcode.FGE, operator.ge)):
            lowered = map_instruction(Instruction(opcode, (3, 1, 2)), ctx)
            ops = [Microop(K.MOV_R, [g(16), g(7)]), Microop(K.MOV_R, [g(19), g(6)]),
                   *lowered, Microop(K.MOV_R, [g(0), g(18)]), Microop(K.RET, [])]
            crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                              data_segment=DataSegment(data=b""))])
            for a, b in pairs:
                with self.subTest(opcode=opcode, a=a, b=b):
                    args = [bits(a), bits(b)]
                    expected = int(compare(a, b))
                    self.assertEqual(MicroopInterpreter().run(crate, entry="f", args=args), expected)
                    self.assertEqual(_run_materialized_native(crate, "f", args), expected)
