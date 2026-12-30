"""Exercise bounded leaf local slots through bytecode lowering and native execution."""
import platform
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


def crate(*functions):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=list(functions), data_segment=DataSegment(data=b""))])


class NativeLocalTests(unittest.TestCase):
    def test_invalid_local_operands_fail_closed(self):
        for kind, operands in (
            (K.LOAD_LOCAL, []), (K.STORE_LOCAL, []),
            (K.LOAD_LOCAL, [g(0), O.imm(-1)]),
            (K.STORE_LOCAL, [O.imm(-1), g(0)]),
            (K.LOAD_LOCAL, [g(0), O.imm(True)]),
            (K.STORE_LOCAL, [O.imm(True), g(0)]),
            (K.LOAD_LOCAL, [O.imm(1), O.imm(0)]),
            (K.STORE_LOCAL, [O.imm(0), O.imm(1)]),
        ):
            fn = MicroopFn(name="bad", microops=[Microop(kind, operands), Microop(K.RET, [])])
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(kind=kind, operands=operands, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout)
            with self.subTest(kind=kind, operands=operands), self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(crate(fn), entry="bad", args=[])

    def test_native_rejects_out_of_page_and_nonleaf(self):
        for ops in (
            [Microop(K.LOAD_LOCAL, [g(0), O.imm(480)])],
            [Microop(K.STORE_LOCAL, [O.imm(480), g(0)])],
            [Microop(K.LOAD_LOCAL, [g(0), O.imm(0)]), Microop(K.CALL_DIRECT, [O.fn_ref(0)])],
        ):
            fn = MicroopFn(name="bad", microops=[*ops, Microop(K.RET, [])])
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(ops=ops, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_bytecode_local_roundtrip_preserves_flags(self):
        for slot in (0, 1, 479):
            ctx = OpcodeMapContext(vreg_map={1: PhysReg(RegClass.GPR, 16), 2: PhysReg(RegClass.GPR, 19)},
                                   const_offsets={}, label_map={}, fn_names={})
            store = map_instruction(Instruction(Opcode.STORE, (slot, 1)), ctx)
            load = map_instruction(Instruction(Opcode.LOAD_MEM, (2, slot)), ctx)
            fn = MicroopFn(name="f", microops=[
                Microop(K.MOV_R, [g(16), g(7)]),
                Microop(K.CMP_R, [g(6), O.imm(0), O.imm(64)]),
                *store, *load,
                Microop(K.BR_IF, [O.label(6), O.cond(CC_EQ)]),
                Microop(K.LOAD_IMM, [g(19), O.imm(42)]),
                Microop(K.MOV_R, [g(0), g(19)]), Microop(K.RET, []),
            ])
            c = crate(fn)
            for value in (-123456789012345, 0, 123456789012345):
                for condition in (0, 1):
                    args = [value, condition]
                    expected = value if condition == 0 else 42
                    with self.subTest(slot=slot, args=args):
                        self.assertEqual(MicroopInterpreter().run(c, entry="f", args=args), expected)
                        self.assertEqual(_run_materialized_native(c, "f", args), expected)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_leaf_slots_reset_on_each_call(self):
        main = MicroopFn(name="main", microops=[
            Microop(K.CALL_DIRECT, [O.fn_ref(1)]),
            Microop(K.LOAD_IMM, [g(7), O.imm(0)]),
            Microop(K.CALL_DIRECT, [O.fn_ref(1)]), Microop(K.RET, []),
        ])
        leaf = MicroopFn(name="leaf", microops=[
            Microop(K.CMP_R, [g(7), O.imm(0), O.imm(64)]),
            Microop(K.BR_IF, [O.label(3), O.cond(CC_EQ)]),
            Microop(K.STORE_LOCAL, [O.imm(479), g(7)]),
            Microop(K.LOAD_LOCAL, [g(0), O.imm(479)]), Microop(K.RET, []),
        ])
        c = crate(main, leaf)
        for entry, args, expected in (("main", [123], 0), ("leaf", [123], 123), ("leaf", [0], 0)):
            with self.subTest(entry=entry, args=args):
                self.assertEqual(MicroopInterpreter().run(c, entry=entry, args=args), expected)
                self.assertEqual(_run_materialized_native(c, entry, args), expected)
