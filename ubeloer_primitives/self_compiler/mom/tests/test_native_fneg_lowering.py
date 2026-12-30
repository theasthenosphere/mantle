"""Exercise scalar sign changes through bytecode lowering and native execution."""
import platform
import unittest

from ubeloer_primitives.self_compiler.codegen.bytecode import Instruction, Opcode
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


class NativeFnegLoweringTests(unittest.TestCase):
    def test_mixed_or_invalid_operands_fail_closed(self):
        x = O.reg(PhysReg(RegClass.XMM, 0))
        for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
            for kind, operands in ((K.FMOV, []), (K.FMOV, [g(0), x]),
                                   (K.FMOV, [x, g(0)]), (K.FNEG, [g(21)]),
                                   (K.FNEG, [O.imm(1)])):
                with self.subTest(layout=layout, kind=kind, operands=operands):
                    fn = MicroopFn(name="bad", microops=[Microop(kind, operands)])
                    with self.assertRaises(MaterializeError):
                        _encode_function(fn, {}, layout)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_lowered_fneg_preserves_bits_and_live_flags(self):
        ctx = OpcodeMapContext(vreg_map={1: PhysReg(RegClass.GPR, 19),
                                         2: PhysReg(RegClass.GPR, 16)},
                               const_offsets={}, label_map={}, fn_names={})
        lowered = map_instruction(Instruction(Opcode.FNEG, (1, 2)), ctx)
        self.assertEqual([op.kind for op in lowered], [K.FMOV, K.FNEG])
        ops = [Microop(K.MOV_R, [g(16), g(7)]),
               Microop(K.CMP_R, [g(6), O.imm(0)]), *lowered,
               Microop(K.BR_IF, [O.label(7), O.cond(CC_EQ)]),
               Microop(K.LOAD_IMM, [g(0), O.imm(123)]), Microop(K.RET, []),
               Microop(K.MOV_R, [g(0), g(19)]), Microop(K.RET, [])]
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                          data_segment=DataSegment(data=b""))])
        for bits in (0, 0x3ff0000000000000, 0x7ff8000000001234, -(1 << 63)):
            expected = bits + (1 << 63) if bits < 0 else bits - (1 << 63)
            with self.subTest(bits=bits):
                self.assertEqual(_run_materialized_native(crate, "f", [bits, 0]), expected)
                self.assertEqual(_run_materialized_native(crate, "f", [bits, 1]), 123)
