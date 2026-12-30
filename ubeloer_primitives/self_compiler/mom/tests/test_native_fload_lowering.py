"""Check bytecode FLOAD against the MOM interpreter and native data mapping."""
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


def crate(ops, data):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[MicroopFn(name="f", microops=ops)],
                      data_segment=DataSegment(data=data))])


class NativeFloadLoweringTests(unittest.TestCase):
    def test_invalid_references_fail_closed(self):
        data = b"\0" * 16
        for ops in ([], [g(0)], [g(0), O.imm(0)], [g(0), O.data_ref(-1)],
                    [g(0), O.data_ref(9)], [g(0), O.data_ref(True)],
                    [g(21), O.data_ref(0)], [O.reg(PhysReg(RegClass.XMM, 0)), O.data_ref(0)]):
            fn = MicroopFn(name="bad", microops=[Microop(K.FLOAD, ops), Microop(K.RET, [])])
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(ops=ops, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout, data_base=0x20000000, data_size=len(data))
            if not ops or ops[0].value.cls is not RegClass.XMM:
                with self.subTest(ops=ops), self.assertRaises(MicroopRuntimeError):
                    MicroopInterpreter().run(crate(fn.microops, data), entry="f", args=[])
        ctx = OpcodeMapContext(vreg_map={}, const_offsets={}, label_map={}, fn_names={})
        with self.assertRaisesRegex(ValueError, "unknown constant"):
            map_instruction(Instruction(Opcode.FLOAD, (1, 4)), ctx)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_lowered_load_preserves_binary64_bits(self):
        patterns = (0, 0x8000000000000000, 0x3ff8000000000000,
                    0x7ff8000000001234, 0xfff0000000000000)
        data = b"padding!" + b"".join(struct.pack("<Q", p) for p in patterns)
        offsets = {i: 8 + 8 * i for i in range(len(patterns))}
        ctx = OpcodeMapContext(vreg_map={1: PhysReg(RegClass.GPR, 19)},
                               const_offsets=offsets, label_map={}, fn_names={})
        for i, pattern in enumerate(patterns):
            lowered = map_instruction(Instruction(Opcode.FLOAD, (1, i)), ctx)
            ops = [*lowered, Microop(K.MOV_R, [g(0), g(19)]), Microop(K.RET, [])]
            program = crate(ops, data)
            expected = struct.unpack("<q", struct.pack("<Q", pattern))[0]
            with self.subTest(pattern=hex(pattern)):
                self.assertEqual(MicroopInterpreter().run(program, entry="f", args=[]), expected)
                self.assertEqual(_run_materialized_native(program, "f", []), expected)
