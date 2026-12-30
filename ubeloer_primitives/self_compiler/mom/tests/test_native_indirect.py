"""Bounded native function-address and indirect-call differential tests."""
import platform
import signal
import subprocess
import tempfile
from pathlib import Path
import unittest

from ubeloer_primitives.self_compiler.codegen.bytecode import Instruction, Opcode
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter, MicroopRuntimeError
from ubeloer_primitives.self_compiler.mom.microop import (
    CC_EQ, DataSegment, Microop, MicroopCrate, MicroopFn, MicroopKind as K,
    MicroopModule, Operand as O, PhysReg, RegClass, Target,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    _encode_function, MaterializeError, _LINUX_LAYOUT, _MANTLEOS_LAYOUT, materialize_crate_to_elf64,
)
from ubeloer_primitives.self_compiler.mom.opcode_to_microop import OpcodeMapContext, map_instruction
from ubeloer_primitives.self_compiler.mom.tests.test_native_materialize import _run_materialized_native


def g(i):
    return O.reg(PhysReg(RegClass.GPR, i))


def crate(main, *others):
    return MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
        MicroopModule(name="m", functions=[main, *others], data_segment=DataSegment(data=b""))])


class NativeIndirectTests(unittest.TestCase):
    def test_rejects_invalid_targets_and_operands(self):
        for operands in ([], [g(4)], [g(21)], [O.imm(0)], [g(0), g(1)]):
            fn = MicroopFn(name="f", microops=[Microop(K.CALL_INDIRECT, operands), Microop(K.RET, [])])
            for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
                with self.subTest(operands=operands, layout=layout), self.assertRaises(MaterializeError):
                    _encode_function(fn, {0: "f"}, layout)
            with self.assertRaises(MicroopRuntimeError):
                MicroopInterpreter().run(crate(fn), "f", [])
        fn = MicroopFn(name="f", microops=[Microop(K.CALL_INDIRECT, [g(7)]), Microop(K.RET, [])])
        with self.assertRaises(MicroopRuntimeError):
            MicroopInterpreter().run(crate(fn), "f", [123])
        for layout in (_LINUX_LAYOUT, _MANTLEOS_LAYOUT):
            with self.assertRaises(MaterializeError):
                _encode_function(fn, {i: str(i) for i in range(33)}, layout)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_real_call_indirect_lowering_and_multiple_targets(self):
        ctx = OpcodeMapContext(vreg_map={1: PhysReg(RegClass.GPR, 16),
                                         2: PhysReg(RegClass.GPR, 7),
                                         3: PhysReg(RegClass.GPR, 19)},
                               const_offsets={}, label_map={}, fn_names={})
        lowered = map_instruction(Instruction(Opcode.CALL_INDIRECT, (1, [2], 3)), ctx)
        one = MicroopFn(name="one", microops=[
            Microop(K.MOV_R, [g(0), g(7)]), Microop(K.ADD_R, [g(0), O.imm(1)]), Microop(K.RET, [])])
        two = MicroopFn(name="two", microops=[
            Microop(K.MOV_R, [g(0), g(7)]), Microop(K.ADD_R, [g(0), O.imm(2)]), Microop(K.RET, [])])
        for name, delta in (("one", 1), ("two", 2)):
            main = MicroopFn(name="main", microops=[
                Microop(K.LEA_SYM, [g(16), O.sym_ref(name)]), *lowered,
                Microop(K.MOV_R, [g(0), g(19)]), Microop(K.RET, [])])
            c = crate(main, one, two)
            for value in (-7, 0, 123456):
                with self.subTest(name=name, value=value):
                    self.assertEqual(MicroopInterpreter().run(c, "main", [value]), value + delta)
                    self.assertEqual(_run_materialized_native(c, "main", [value]), value + delta)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_target_register_aliases_dispatch_temporaries(self):
        leaf = MicroopFn(name="leaf", microops=[
            Microop(K.LOAD_IMM, [g(0), O.imm(42)]), Microop(K.RET, []),
        ])
        for target in (0, 2, 10, 11, 16, 20):
            main = MicroopFn(name="main", microops=[
                Microop(K.LEA_SYM, [g(target), O.sym_ref("leaf")]),
                Microop(K.CALL_INDIRECT, [g(target)]), Microop(K.RET, []),
            ])
            c = crate(main, leaf)
            with self.subTest(target=target):
                self.assertEqual(MicroopInterpreter().run(c, "main", []), 42)
                self.assertEqual(_run_materialized_native(c, "main", []), 42)

    @unittest.skipUnless(platform.machine() == "x86_64", "requires x86-64")
    def test_dispatch_preserves_flags_and_scratch_registers(self):
        main = MicroopFn(name="main", microops=[
            Microop(K.LOAD_IMM, [g(10), O.imm(11)]),
            Microop(K.LOAD_IMM, [g(11), O.imm(13)]),
            Microop(K.CMP_R, [g(7), O.imm(0), O.imm(64)]),
            Microop(K.ADD_R, [g(6), O.imm(1)]),
            Microop(K.LEA_SYM, [g(16), O.sym_ref("leaf")]),
            Microop(K.CALL_INDIRECT, [g(16)]),
            Microop(K.CMP_R, [g(7), O.imm(999), O.imm(64)]),
            Microop(K.ADD_R, [g(0), g(10)]),
            Microop(K.ADD_R, [g(0), g(11)]), Microop(K.RET, []),
        ])
        leaf = MicroopFn(name="leaf", microops=[
            Microop(K.BR_IF, [O.label(3), O.cond(CC_EQ)]),
            Microop(K.LOAD_IMM, [g(0), O.imm(100)]), Microop(K.RET, []),
            Microop(K.LOAD_IMM, [g(0), O.imm(200)]), Microop(K.RET, []),
        ])
        c = crate(main, leaf)
        for value, expected in ((0, 224), (1, 124)):
            with self.subTest(value=value):
                self.assertEqual(MicroopInterpreter().run(c, "main", [value, 0]), expected)
                self.assertEqual(_run_materialized_native(c, "main", [value, 0]), expected)

    @unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64",
                         "requires Linux x86-64")
    def test_native_unknown_target_traps(self):
        import resource

        main = MicroopFn(name="main", microops=[
            Microop(K.CALL_INDIRECT, [g(7)]), Microop(K.RET, []),
        ])
        c = crate(main)
        def disable_core():
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "probe"
            binary.write_bytes(materialize_crate_to_elf64(c, "main", [123]))
            binary.chmod(0o700)
            proc = subprocess.run([str(binary)], capture_output=True, preexec_fn=disable_core, timeout=10)
        self.assertEqual(proc.returncode, -signal.SIGILL)
        self.assertEqual(proc.stdout, b"")
