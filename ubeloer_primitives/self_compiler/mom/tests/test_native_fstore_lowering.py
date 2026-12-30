"""Check native FSTORE against the bytecode lowering and integer bit stores."""
import platform
import unittest

from ubeloer_primitives.self_compiler.mom.microop import (
    DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _encode_function, _LINUX_LAYOUT, _MANTLEOS_LAYOUT,
)
from ubeloer_primitives.self_compiler.mom.opcode_to_microop import (
    OpcodeMapContext, map_instruction,
)
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native
from ubeloer_primitives.self_compiler.codegen.bytecode import Instruction, Opcode


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


class FstoreLoweringTests(unittest.TestCase):
    def test_gpr_encoding_matches_store_r(self):
        for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
            for base in (4, 5, 12, 16, 19):
                for src in range(21):
                    for disp in (0, -8, 128):
                        with self.subTest(layout=layout, base=base, src=src, disp=disp):
                            mem = O.mem(PhysReg(RegClass.GPR, base), disp)
                            f = MicroopFn(name="f", microops=[Microop(K.FSTORE, [mem, g(src)]), Microop(K.RET, [])])
                            s = MicroopFn(name="f", microops=[Microop(K.STORE_R, [mem, g(src), O.imm(8)]), Microop(K.RET, [])])
                            self.assertEqual(_encode_function(f, {}, layout)[0], _encode_function(s, {}, layout)[0])

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_lowered_opcode_executes(self):
        ctx = OpcodeMapContext(vreg_map={1: PhysReg(RegClass.GPR, 16)},
                               const_offsets={}, label_map={}, fn_names={})
        lowered = map_instruction(Instruction(Opcode.FSTORE, (0, 1)), ctx)
        self.assertEqual(lowered[0].kind, K.FSTORE)
        mem = O.mem(PhysReg(RegClass.GPR, 5), -8)
        ops = [Microop(K.MOV_R, [g(5), g(4)]), Microop(K.MOV_R, [g(16), g(7)]),
               *lowered, Microop(K.LOAD_R, [g(0), mem, O.imm(8)]), Microop(K.RET, [])]
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                          data_segment=DataSegment(data=b""))])
        for bits in (0, 0x3ff0000000000000, 0x7ff8000000001234, -(1 << 63)):
            with self.subTest(bits=bits):
                self.assertEqual(_run_materialized_native(crate, "f", [bits]), bits)
