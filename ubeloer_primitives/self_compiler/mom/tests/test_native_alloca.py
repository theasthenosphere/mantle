"""Exercise bounded fixed-size native stack allocations and rejection paths."""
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


def reg(i):
    return PhysReg(RegClass.GPR, i)


def g(i):
    return O.reg(reg(i))


def crate(*functions):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=list(functions), data_segment=DataSegment(data=b""))])


class NativeAllocaTests(unittest.TestCase):
    def test_callee_saved_and_malformed_operands_rejected(self):
        alloc = Microop(K.ALLOCA, [g(16), O.imm(8)])
        malformed = [
            # RSI/RDI are volatile on SysV but nonvolatile on Win64.
            *([Microop(K.ALLOCA, [g(i), O.imm(8)])] for i in (0, 3, 4, 5, 6, 7, 12, 13, 14, 15)),
            [alloc, Microop(K.MOV_R, [g(6), g(0)])],
            [alloc, Microop(K.LOAD_R, [g(7), O.mem(reg(16), 0)])],
            [alloc, Microop(K.MOV_R, [g(3), g(7)])],
            [alloc, Microop(K.LOAD_R, [g(12), O.mem(reg(16), 0)])],
            [alloc, Microop(K.MOV_R, [g(0)])],
            [alloc, Microop(K.ADD_R, [g(0), g(7), O.imm(1)])],
            [alloc, Microop(K.CMP_R, [g(0), g(7), O.imm(0)])],
            [alloc, Microop(K.TEST_R, [g(0), O.imm(1 << 40)])],
            [alloc, Microop(K.STORE_R, [O.mem(reg(16), 0), O.imm(1)])],
            [alloc, Microop(K.LOAD_R, [O.imm(1), O.mem(reg(16), 0)])],
            [alloc, Microop(K.BR_IF, [O.label(2), O.imm(0)])],
            [alloc, Microop(K.NOP, [g(7)])],
        ]
        for ops in malformed:
            fn = MicroopFn(name="bad", microops=[*ops, Microop(K.RET, [])])
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(ops=ops, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout)
            with self.subTest(ops=ops), self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(crate(fn), entry="bad", args=[])

    def test_memory_base_requires_exact_integer_register_index(self):
        for idx in (16.0, True, [16], {"index": 16}):
            fn = MicroopFn(name="bad", microops=[
                Microop(K.ALLOCA, [g(16), O.imm(8)]),
                Microop(K.LOAD_R, [g(0), O.mem(reg(idx), 0)]), Microop(K.RET, []),
            ])
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(idx=idx, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout)
            with self.subTest(idx=idx), self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(crate(fn), entry="bad", args=[])

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_byte_width_preserves_adjacent_bytes(self):
        fn = MicroopFn(name="f", microops=[
            Microop(K.ALLOCA, [g(16), O.imm(8)]),
            Microop(K.STORE_R, [O.mem(reg(16), 0), g(7)]),
            Microop(K.STORE_R, [O.mem(reg(16), 1), g(6), O.imm(1)]),
            Microop(K.LOAD_R, [g(18), O.mem(reg(16), 1), O.imm(1)]),
            Microop(K.LOAD_R, [g(0), O.mem(reg(16), 0)]),
            Microop(K.ADD_R, [g(0), g(18)]), Microop(K.RET, []),
        ])
        c = crate(fn)
        for original, byte in ((0x1122334455667788, 0xAA), (0x102030405060708, 0x1234)):
            expected = ((original & ~0xFF00) | ((byte & 255) << 8)) + (byte & 255)
            with self.subTest(original=original, byte=byte):
                self.assertEqual(MicroopInterpreter().run(c, entry="f", args=[original, byte]), expected)
                self.assertEqual(_run_materialized_native(c, "f", [original, byte]), expected)

    def test_escaping_two_call_alias_is_rejected(self):
        # A stack-backed return would reuse the same address on the second
        # call, changing the first allocation's contents.
        main = MicroopFn(name="main", microops=[
            Microop(K.CALL_DIRECT, [O.fn_ref(1)]),
            Microop(K.MOV_R, [g(19), g(0)]),
            Microop(K.CALL_DIRECT, [O.fn_ref(1)]),
            Microop(K.LOAD_R, [g(0), O.mem(reg(19), 0)]), Microop(K.RET, []),
        ])
        leaf = MicroopFn(name="leaf", microops=[
            Microop(K.ALLOCA, [g(16), O.imm(8)]),
            Microop(K.STORE_R, [O.mem(reg(16), 0), g(7)]),
            Microop(K.MOV_R, [g(0), g(16)]), Microop(K.RET, []),
        ])
        for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
            with self.assertRaises(MaterializeError):
                _encode_function(leaf, {}, layout)
        with self.assertRaises(MicroopRuntimeError):
            MicroopInterpreter().run(crate(main, leaf), entry="main", args=[123])

    def test_pointer_storage_bounds_and_size_limits(self):
        alloc = Microop(K.ALLOCA, [g(16), O.imm(8)])
        cases = (
            [Microop(K.ALLOCA, [g(16), O.imm(1 << 100)])],
            [Microop(K.ALLOCA, [g(16), O.imm(4096)]), Microop(K.ALLOCA, [g(19), O.imm(1)])],
            [Microop(K.ALLOCA, [g(0), O.imm(8)])],
            [alloc, Microop(K.STORE_R, [O.mem(reg(16), 0), g(16)])],
            [alloc, Microop(K.LOAD_R, [g(0), O.mem(reg(16), 1)])],
            [alloc, Microop(K.LOAD_BYTE_R, [g(0), O.mem(reg(16), -1)])],
            [alloc, Microop(K.LOAD_R, [g(0), O.mem(reg(7), 0)])],
            [Microop(K.BR_IF, [O.label(2), O.cond(CC_EQ)]), alloc,
             Microop(K.LOAD_R, [g(0), O.mem(reg(16), 0)])],
        )
        for ops in cases:
            fn = MicroopFn(name="bad", microops=[*ops, Microop(K.RET, [])])
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(ops=ops, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout)
            with self.subTest(ops=ops), self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(crate(fn), entry="bad", args=[])

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_pointer_register_cleared_after_return(self):
        main = MicroopFn(name="main", microops=[
            Microop(K.CALL_DIRECT, [O.fn_ref(1)]),
            Microop(K.CALL_DIRECT, [O.fn_ref(1)]),
            Microop(K.MOV_R, [g(0), g(16)]), Microop(K.RET, []),
        ])
        leaf = MicroopFn(name="leaf", microops=[
            Microop(K.ALLOCA, [g(16), O.imm(8)]),
            Microop(K.STORE_R, [O.mem(reg(16), 0), g(7)]),
            Microop(K.LOAD_R, [g(0), O.mem(reg(16), 0)]), Microop(K.RET, []),
        ])
        c = crate(main, leaf)
        self.assertEqual(MicroopInterpreter().run(c, entry="main", args=[123]), 0)
        self.assertEqual(_run_materialized_native(c, "main", [123]), 0)

    def test_invalid_and_unsafe_frames_rejected(self):
        alloc = Microop(K.ALLOCA, [g(16), O.imm(8)])
        for ops in (
            [Microop(K.ALLOCA, [])], [Microop(K.ALLOCA, [g(0), O.imm(0)])],
            [Microop(K.ALLOCA, [g(0), O.imm(-1)])],
            [Microop(K.ALLOCA, [g(0), O.imm(True)])],
            [Microop(K.ALLOCA, [g(0), g(1)])],
            [Microop(K.ALLOCA, [g(4), O.imm(8)])],
            [Microop(K.ALLOCA, [g(0), O.imm(4097)])],
            [Microop(K.ALLOCA, [g(0), O.imm(4096)]), alloc],
            [alloc, Microop(K.CALL_DIRECT, [O.fn_ref(0)])],
            [alloc, Microop(K.PUSH_R, [g(0)])],
            [alloc, Microop(K.POP_R, [g(0)])],
            [alloc, Microop(K.MOV_R, [g(0), g(4)])],
            [alloc, Microop(K.LOAD_R, [g(0), O.mem(reg(4), 0)])],
            [alloc, Microop(K.BR, [O.label(0)])],
            [alloc, Microop(K.BR_IF, [O.label(1), O.cond(CC_EQ)])],
        ):
            fn = MicroopFn(name="bad", microops=[*ops, Microop(K.RET, [])])
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(ops=ops, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {}, layout)
        fn = MicroopFn(name="fallthrough", microops=[alloc])
        for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
            with self.assertRaises(MaterializeError):
                _encode_function(fn, {}, layout)
        for op in (Microop(K.ALLOCA, []), Microop(K.ALLOCA, [g(0), O.imm(0)]),
                   Microop(K.ALLOCA, [g(0), g(1)])):
            fn = MicroopFn(name="bad", microops=[op, Microop(K.RET, [])])
            with self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(crate(fn), entry="bad", args=[])

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_lowered_closure_allocations_are_distinct_and_zeroed(self):
        ctx = OpcodeMapContext(vreg_map={1: reg(16), 2: reg(19)},
                               const_offsets={}, label_map={}, fn_names={})
        first = map_instruction(Instruction(Opcode.CLOSURE_CREATE, (1,)), ctx)
        second = map_instruction(Instruction(Opcode.CLOSURE_CREATE, (2,)), ctx)
        fn = MicroopFn(name="f", microops=[
            Microop(K.CMP_R, [g(7), O.imm(0), O.imm(64)]), *first,
            Microop(K.STORE_R, [O.mem(reg(16), 8), g(7)]), *second,
            Microop(K.LOAD_R, [g(18), O.mem(reg(19), 8)]),
            Microop(K.LOAD_R, [g(0), O.mem(reg(16), 8)]),
            Microop(K.ADD_R, [g(0), g(18)]),
            Microop(K.BR_IF, [O.label(9), O.cond(CC_EQ)]),
            Microop(K.RET, []), Microop(K.LOAD_IMM, [g(0), O.imm(42)]), Microop(K.RET, []),
        ])
        c = crate(fn)
        for value in (0, 17, -1234567890123):
            expected = 42 if value == 0 else value
            with self.subTest(value=value):
                self.assertEqual(MicroopInterpreter().run(c, entry="f", args=[value]), expected)
                self.assertEqual(_run_materialized_native(c, "f", [value]), expected)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_frame_restored_after_leaf_call_and_rounded_sizes(self):
        main = MicroopFn(name="main", microops=[
            Microop(K.CALL_DIRECT, [O.fn_ref(1)]),
            Microop(K.CALL_DIRECT, [O.fn_ref(1)]), Microop(K.RET, []),
        ])
        leaf = MicroopFn(name="leaf", microops=[
            Microop(K.ALLOCA, [g(16), O.imm(1)]),
            Microop(K.ALLOCA, [g(19), O.imm(4080)]),
            Microop(K.LOAD_BYTE_R, [g(0), O.mem(reg(16), 0)]),
            Microop(K.RET, []),
        ])
        c = crate(main, leaf)
        self.assertEqual(MicroopInterpreter().run(c, entry="main", args=[]), 0)
        self.assertEqual(_run_materialized_native(c, "main", []), 0)
