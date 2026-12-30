"""Differential checks for bytecode LOAD through native data references."""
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


def crate(ops, data, base=None):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                      data_segment=DataSegment(data=data, data_base=base))])


class NativeConstLoadTests(unittest.TestCase):
    def test_invalid_references_fail_closed(self):
        for operands in ([], [g(0)], [g(0), O.imm(0)], [g(0), O.data_ref(-1)],
                         [g(0), O.data_ref(9)], [g(0), O.data_ref(True)], [g(21), O.data_ref(0)],
                         [O.reg(PhysReg(RegClass.XMM, 0)), O.data_ref(0)]):
            fn = MicroopFn(name="bad", microops=[Microop(K.LOAD_CONST_REF, operands), Microop(K.RET, [])])
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(operands=operands, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout, data_base=0x20000000, data_size=16)
            with self.subTest(operands=operands), self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(crate(fn.microops, bytes(16)), entry="f", args=[])
        ctx = OpcodeMapContext(vreg_map={}, const_offsets={}, label_map={}, fn_names={})
        with self.assertRaisesRegex(ValueError, "unknown constant"):
            map_instruction(Instruction(Opcode.LOAD, (1, 99)), ctx)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_lowered_load_matches_oracle_and_preserves_flags(self):
        values = (0, -1, -(1 << 63), (1 << 63) - 1, 0x123456789abcdef)
        data = b"pad" + b"".join(struct.pack("<q", v) for v in values)
        offsets = {i: 3 + 8 * i for i in range(len(values))}
        for reg in (0, 12, 19, 20):
            ctx = OpcodeMapContext(vreg_map={1: PhysReg(RegClass.GPR, reg)},
                                   const_offsets=offsets, label_map={}, fn_names={})
            for i, expected in enumerate(values):
                lowered = map_instruction(Instruction(Opcode.LOAD, (1, i)), ctx)
                ops = [Microop(K.CMP_R, [g(7), O.imm(0)]), *lowered,
                       Microop(K.BR_IF, [O.label(5), O.cond(CC_EQ)]),
                       Microop(K.LOAD_IMM, [g(0), O.imm(123)]), Microop(K.RET, []),
                       Microop(K.MOV_R, [g(0), g(reg)]), Microop(K.RET, [])]
                # An explicit base above 4 GiB exercises full-width addresses.
                for base in (None, 0x100002000):
                    program = crate(ops, data, base)
                    with self.subTest(reg=reg, value=expected, base=base):
                        for arg, result in ((0, expected), (1, 123)):
                            self.assertEqual(MicroopInterpreter().run(program, entry="f", args=[arg]), result)
                            self.assertEqual(_run_materialized_native(program, "f", [arg]), result)
