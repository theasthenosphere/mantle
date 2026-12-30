#!/usr/bin/env python3
"""Differential native host execution tests for MOM -> x86-64 ELF64 materializer."""

from __future__ import annotations

import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

TOOLS_DIR = Path(__file__).resolve().parents[4] / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
from ubeloer_compile import validate_linux_elf

from ubeloer_primitives.self_compiler.mom.dropin_runner import (
    DropinError,
    lift_dropin_binary,
    run_dropin_crate,
)
from ubeloer_primitives.self_compiler.mom.elf_lifter import GLOBAL_DATA_BASE, lift_function_bytes
from ubeloer_primitives.self_compiler.mom.interpreter import MicroopInterpreter
from ubeloer_primitives.self_compiler.mom.microop import (
    CC_EQ,
    CC_LT,
    CC_NE,
    CC_NP,
    CC_P,
    CC_ULT,
    DataSegment,
    Microop,
    MicroopCrate,
    MicroopFn,
    MicroopKind,
    MicroopModule,
    Operand,
    PhysReg,
    RegClass,
    Target,
)
from ubeloer_primitives.self_compiler.mom.native_dropin import (
    materialize_dropin_binary,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    CODE_VADDR,
    FS_TLS_BASE,
    GS_TLS_BASE,
    MANTLEOS_CODE_VADDR,
    MANTLEOS_DATA_BASE,
    MANTLEOS_LOAD_LIMIT,
    MANTLEOS_SCRATCH_BASE,
    MANTLEOS_UBMETA_NOTE,
    SCRATCH_BASE,
    TLS_REGION_SIZE,
    MaterializeError,
    materialize_crate_to_elf64,
)
from ubeloer_primitives.self_compiler.mom.pe_lifter import (
    build_minimal_pe32plus,
    lift_pe32plus_to_mom,
)
from ubeloer_primitives.self_compiler.mom.tests.test_dropin_runner import _compile_linux_elf_obj
from ubeloer_primitives.self_compiler.mom.tests.test_pe_lifter import _compile_win64_c_to_pe


def _run_materialized_native(crate: MicroopCrate, entry: str, args: list[int]) -> int:
    """Materialize crate to ELF64 in a temp sandbox, validate with validate_linux_elf,
    execute natively on the host Linux x86-64 CPU, and return signed i64 RAX."""
    elf_bytes = materialize_crate_to_elf64(crate, entry, args)
    with tempfile.TemporaryDirectory(prefix="mom-native-exec-") as td:
        bin_path = Path(td) / "lifted_native"
        bin_path.write_bytes(elf_bytes)
        bin_path.chmod(0o755)
        validate_linux_elf(bin_path)
        proc = subprocess.run([str(bin_path)], capture_output=True, timeout=10)
        if proc.returncode != 0:
            raise AssertionError(f"Native execution failed rc={proc.returncode} stderr={proc.stderr!r}")
        if len(proc.stdout) != 8:
            raise AssertionError(f"Expected 8-byte stdout result, got {len(proc.stdout)} bytes")
        return struct.unpack("<q", proc.stdout)[0]


class NativeMaterializeTests(unittest.TestCase):
    def test_virtual_mul_constants_preserve_flags(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            for dst in range(16, 21):
                for imm in (0, 1):
                    fn = MicroopFn(name="mul", microops=[
                        Microop(MicroopKind.MUL_R, [reg(dst), Operand.imm(imm)]),
                        Microop(MicroopKind.RET, [])])
                    code, _ = native._encode_function(fn, {}, layout)
                    self.assertEqual(len(code), 1 if imm else 13)
                    if imm:
                        self.assertEqual(code, b"\xc3")
        for imm in (0, 1, -1, 2):
            fn = MicroopFn(name="mul", microops=[
                Microop(MicroopKind.MOV_R, [reg(20), reg(7)]),
                Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
                Microop(MicroopKind.MUL_R, [reg(20), Operand.imm(imm)]),
                Microop(MicroopKind.BR_IF, [Operand.label(6), Operand.cond(CC_EQ)]),
                Microop(MicroopKind.MOV_R, [reg(0), reg(20)]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(37)]),
                Microop(MicroopKind.RET, [])])
            crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))])
            for arg in (0, 1, -3, 0x12345678):
                self.assertEqual(_run_materialized_native(crate, "mul", [arg]),
                                 run_dropin_crate(crate, "mul", [arg]))

    def test_virtual_mul_fold_rejects_other_operands(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for ops in ([reg(0), Operand.imm(0)], [reg(20), reg(20)],
                    [reg(20), Operand.imm(2)], [reg(20), Operand.imm(0), Operand.imm(1)]):
            self.assertIsNone(native._virtual_mul_constant(Microop(MicroopKind.MUL_R, ops)))

    def test_virtual_identity_alu_emits_no_code_or_guards(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            for kind in (MicroopKind.AND_R, MicroopKind.OR_R):
                for dst in range(16, 21):
                    fn = MicroopFn(name="identity", microops=[
                        Microop(kind, [reg(dst), reg(dst)]), Microop(MicroopKind.RET, [])])
                    code, _ = native._encode_function(fn, {}, layout)
                    self.assertEqual(code, b"\xc3")

    def test_virtual_identity_branch_entry_and_grouped_flags(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        fn = MicroopFn(name="identity", microops=[
            Microop(MicroopKind.LOAD_IMM, [reg(20), Operand.imm(10)]),
            Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
            Microop(MicroopKind.BR_IF, [Operand.label(4), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.ADD_R, [reg(20), Operand.imm(3)]),
            Microop(MicroopKind.AND_R, [reg(20), reg(20)]),
            Microop(MicroopKind.SUB_R, [reg(20), Operand.imm(2)]),
            Microop(MicroopKind.OR_R, [reg(20), reg(20)]),
            Microop(MicroopKind.ADD_R, [reg(20), Operand.imm(5)]),
            Microop(MicroopKind.BR_IF, [Operand.label(11), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(37)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.MOV_R, [reg(0), reg(20)]),
            Microop(MicroopKind.RET, []),
        ])
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
        ])
        for arg, expected in ((0, 13), (1, 37), (-1, 37)):
            self.assertEqual(_run_materialized_native(crate, "identity", [arg]), expected)
            self.assertEqual(run_dropin_crate(crate, "identity", [arg]), expected)

    def test_virtual_self_zero_size_and_layout(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            for kind in (MicroopKind.SUB_R, MicroopKind.XOR_R):
                for dst in range(16, 21):
                    fn = MicroopFn(name="zero", microops=[
                        Microop(kind, [reg(dst), reg(dst)]), Microop(MicroopKind.RET, [])])
                    with patch.object(native, "_compute_flags_live_after", return_value=[False, False]):
                        code, _ = native._encode_function(fn, {}, layout)
                    self.assertEqual(len(code), 13)
                    self.assertEqual(code[:4], bytes.fromhex("48c70425"))
                    self.assertEqual(struct.unpack_from("<I", code, 4)[0], layout.scratch_addr(dst))
                    baseline = bytearray()
                    mapping, plan = native._resolve_regs_with_layout(baseline, [dst, dst], [dst], layout)
                    native._encode_alu_rr(baseline, 0x29, mapping[dst], mapping[dst])
                    native._finish_regs_with_layout(baseline, plan, layout)
                    self.assertLess(len(code) - 1, len(baseline))

    def test_virtual_self_zero_grouped_flags_native_oracle(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for kind in (MicroopKind.SUB_R, MicroopKind.XOR_R):
            fn = MicroopFn(name="zero", microops=[
                Microop(MicroopKind.MOV_R, [reg(20), reg(7)]),
                Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
                Microop(kind, [reg(20), reg(20)]),
                Microop(MicroopKind.ADD_R, [reg(20), Operand.imm(5)]),
                Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(CC_EQ)]),
                Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(37)]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.MOV_R, [reg(0), reg(20)]),
                Microop(MicroopKind.RET, []),
            ])
            crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
            ])
            for arg in (0, 1, -1, -0x8000000000000000):
                with self.subTest(kind=kind, arg=arg):
                    self.assertEqual(_run_materialized_native(crate, "zero", [arg]),
                                     run_dropin_crate(crate, "zero", [arg]))

    def test_virtual_self_cmp_test_size_and_layout(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            for kind, size in ((MicroopKind.CMP_R, 3), (MicroopKind.TEST_R, 12)):
                for lhs in range(16, 21):
                    fn = MicroopFn(name="self", microops=[
                        Microop(kind, [reg(lhs), reg(lhs), Operand.imm(64)]),
                        Microop(MicroopKind.RET, []),
                    ])
                    code, _ = native._encode_function(fn, {}, layout)
                    self.assertEqual(len(code), size + 1)
                    if kind is MicroopKind.TEST_R:
                        self.assertEqual(struct.unpack_from("<I", code, 4)[0], layout.scratch_addr(lhs))
                    baseline = bytearray()
                    mapping, plan = native._resolve_regs_with_layout(baseline, [lhs, lhs], [], layout)
                    native._encode_alu_rr(baseline, 0x39, mapping[lhs], mapping[lhs])
                    native._finish_regs_with_layout(baseline, plan, layout)
                    self.assertLess(size, len(baseline))

    def test_virtual_self_cmp_test_all_flags_and_register_preservation(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for kind in (MicroopKind.CMP_R, MicroopKind.TEST_R):
            for cc in range(16):
                fn = MicroopFn(name="self", microops=[
                    Microop(MicroopKind.MOV_R, [reg(20), reg(7)]),
                    Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(0x55)]),
                    Microop(kind, [reg(20), reg(20), Operand.imm(64)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(6), Operand.cond(cc)]),
                    Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(0)]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.RET, []),
                ])
                crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                    MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
                ])
                for arg in (0, 1, 3, 128, -1, -0x8000000000000000):
                    with self.subTest(kind=kind, cc=cc, arg=arg):
                        self.assertEqual(_run_materialized_native(crate, "self", [arg]),
                                         run_dropin_crate(crate, "self", [arg]))

    def test_virtual_pair_cmp_test_size_and_layout(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            for kind in (MicroopKind.CMP_R, MicroopKind.TEST_R):
                for lhs in range(16, 21):
                    for rhs in range(16, 21):
                        if lhs == rhs:
                            continue
                        fn = MicroopFn(name="pair", microops=[
                            Microop(kind, [reg(lhs), reg(rhs), Operand.imm(64)]),
                            Microop(MicroopKind.RET, []),
                        ])
                        code, _ = native._encode_function(fn, {}, layout)
                        self.assertEqual(len(code), 33)
                        self.assertEqual(struct.unpack_from("<I", code, 12)[0], layout.scratch_addr(rhs))
                        self.assertEqual(struct.unpack_from("<I", code, 20)[0], layout.scratch_addr(lhs))
                        baseline = bytearray()
                        mapping, plan = native._resolve_regs_with_layout(baseline, [lhs, rhs], [], layout)
                        native._encode_alu_rr(baseline, 0x39, mapping[lhs], mapping[rhs])
                        native._finish_regs_with_layout(baseline, plan, layout)
                        self.assertLess(len(code) - 1, len(baseline))

    def test_virtual_pair_cmp_test_native_oracle_flags(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for kind, conditions in ((MicroopKind.CMP_R, (CC_EQ, CC_LT, CC_ULT)),
                                 (MicroopKind.TEST_R, (CC_EQ, CC_P, CC_NP))):
            for lhs, rhs in ((16, 20), (20, 16)):
                for cc in conditions:
                    fn = MicroopFn(name="pair", microops=[
                        Microop(MicroopKind.MOV_R, [reg(16), reg(7)]),
                        Microop(MicroopKind.LOAD_IMM, [reg(20), Operand.imm(-128)]),
                        Microop(MicroopKind.LOAD_IMM, [reg(11), Operand.imm(0x55)]),
                        Microop(kind, [reg(lhs), reg(rhs), Operand.imm(64)]),
                        Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(cc)]),
                        Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(0)]),
                        Microop(MicroopKind.RET, []),
                        Microop(MicroopKind.MOV_R, [reg(0), reg(11)]),
                        Microop(MicroopKind.RET, []),
                    ])
                    crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                        MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
                    ])
                    for arg in (-129, -128, 0, 1, 128):
                        with self.subTest(kind=kind, lhs=lhs, rhs=rhs, cc=cc, arg=arg):
                            self.assertEqual(_run_materialized_native(crate, "pair", [arg]),
                                             run_dropin_crate(crate, "pair", [arg]))

    def test_virtual_pair_alu_size_and_layout(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            for dst in range(16, 21):
                for src in range(16, 21):
                    if dst == src:
                        continue
                    code = bytearray()
                    native._encode_alu_virtual_pair(code, 0x29, dst, src, layout)
                    self.assertEqual(len(code), 32)
                    self.assertEqual(struct.unpack_from("<I", code, 12)[0], layout.scratch_addr(src))
                    self.assertEqual(struct.unpack_from("<I", code, 20)[0], layout.scratch_addr(dst))
                    baseline = bytearray()
                    mapping, plan = native._resolve_regs_with_layout(baseline, [dst, src], [dst], layout)
                    native._encode_alu_rr(baseline, 0x29, mapping[dst], mapping[src])
                    native._finish_regs_with_layout(baseline, plan, layout)
                    self.assertLess(len(code), len(baseline))

    def test_virtual_pair_alu_native_oracle_and_temp_flags(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for kind in (MicroopKind.ADD_R, MicroopKind.SUB_R, MicroopKind.AND_R,
                     MicroopKind.OR_R, MicroopKind.XOR_R):
            for dst, src in ((16, 20), (20, 16)):
                fn = MicroopFn(name="pair", microops=[
                    Microop(MicroopKind.LOAD_IMM, [reg(dst), Operand.imm(0x123456789)]),
                    Microop(MicroopKind.LOAD_IMM, [reg(src), Operand.imm(-129)]),
                    Microop(MicroopKind.LOAD_IMM, [reg(11), Operand.imm(0x55)]),
                    Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
                    Microop(kind, [reg(dst), reg(src)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(8), Operand.cond(CC_EQ)]),
                    Microop(MicroopKind.MOV_R, [reg(0), reg(11)]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.MOV_R, [reg(0), reg(dst)]),
                    Microop(MicroopKind.RET, []),
                ])
                crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                    MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
                ])
                for arg in (0, 1):
                    with self.subTest(kind=kind, dst=dst, src=src, arg=arg):
                        self.assertEqual(_run_materialized_native(crate, "pair", [arg]),
                                         run_dropin_crate(crate, "pair", [arg]))

    def test_virtual_test_direct_size_and_layout(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            for lhs, rhs, size in ((20, reg(11), 8), (11, reg(20), 8),
                                   (20, Operand.imm(-1), 12),
                                   (20, Operand.imm(0x7FFFFFFF), 12)):
                fn = MicroopFn(name="test", microops=[
                    Microop(MicroopKind.TEST_R, [reg(lhs), rhs, Operand.imm(64)]),
                    Microop(MicroopKind.RET, []),
                ])
                code, _ = native._encode_function(fn, {}, layout)
                self.assertEqual(len(code), size + 1)
                self.assertEqual(struct.unpack_from("<I", code, 4)[0], layout.scratch_addr(20))
            for width in (8, 16, 32):
                fn = MicroopFn(name="narrow", microops=[
                    Microop(MicroopKind.TEST_R, [reg(20), Operand.imm(1), Operand.imm(width)]),
                    Microop(MicroopKind.RET, []),
                ])
                code, _ = native._encode_function(fn, {}, layout)
                self.assertGreater(len(code), 13)

    def test_virtual_test_native_oracle_flags(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for lhs, rhs in ((20, reg(7)), (7, reg(20)), (20, Operand.imm(0)),
                         (20, Operand.imm(0x7FFFFFFF)), (20, Operand.imm(-0x80000000)),
                         (20, Operand.imm(-1))):
            for cc in (CC_EQ, CC_P, CC_NP):
                fn = MicroopFn(name="test", microops=[
                    Microop(MicroopKind.LOAD_IMM, [reg(20), Operand.imm(0x123456789)]),
                    Microop(MicroopKind.TEST_R, [reg(lhs), rhs, Operand.imm(64)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(5), Operand.cond(cc)]),
                    Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(0)]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(1)]),
                    Microop(MicroopKind.RET, []),
                ])
                crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                    MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
                ])
                for arg in (-1, 0, 1, 0x100):
                    with self.subTest(lhs=lhs, rhs=rhs, cc=cc, arg=arg):
                        self.assertEqual(_run_materialized_native(crate, "test", [arg]),
                                         run_dropin_crate(crate, "test", [arg]))

    def test_virtual_cmp_direct_size_layout_and_width(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            for lhs, rhs, size in ((20, reg(11), 8), (11, reg(20), 8),
                                   (20, Operand.imm(-128), 9),
                                   (20, Operand.imm(128), 12)):
                fn = MicroopFn(name="cmp", microops=[
                    Microop(MicroopKind.CMP_R, [reg(lhs), rhs, Operand.imm(64)]),
                    Microop(MicroopKind.RET, []),
                ])
                code, _ = native._encode_function(fn, {}, layout)
                self.assertEqual(len(code), size + 1)
                self.assertEqual(struct.unpack_from("<I", code, 4)[0], layout.scratch_addr(20))
            for width in (8, 16, 32):
                fn = MicroopFn(name="narrow", microops=[
                    Microop(MicroopKind.CMP_R, [reg(20), Operand.imm(1), Operand.imm(width)]),
                    Microop(MicroopKind.RET, []),
                ])
                code, _ = native._encode_function(fn, {}, layout)
                self.assertGreater(len(code), 13)

    def test_virtual_cmp_native_oracle_flags(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for lhs, rhs in ((20, reg(7)), (7, reg(20)), (20, Operand.imm(-128)),
                         (20, Operand.imm(128)), (20, Operand.imm(-0x80000000))):
            for cc in (CC_EQ, CC_LT, CC_ULT):
                fn = MicroopFn(name="cmp", microops=[
                    Microop(MicroopKind.LOAD_IMM, [reg(20), Operand.imm(-128)]),
                    Microop(MicroopKind.CMP_R, [reg(lhs), rhs, Operand.imm(64)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(5), Operand.cond(cc)]),
                    Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(0)]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(1)]),
                    Microop(MicroopKind.RET, []),
                ])
                crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                    MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
                ])
                for arg in (-129, -128, 0, 128):
                    with self.subTest(lhs=lhs, rhs=rhs, cc=cc, arg=arg):
                        self.assertEqual(_run_materialized_native(crate, "cmp", [arg]),
                                         run_dropin_crate(crate, "cmp", [arg]))

    def test_mixed_alu_direct_encoding_layout_and_size(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            for kind in (MicroopKind.ADD_R, MicroopKind.SUB_R, MicroopKind.AND_R,
                         MicroopKind.OR_R, MicroopKind.XOR_R):
                for dst, src in ((16, 11), (11, 20)):
                    fn = MicroopFn(name="alu", microops=[
                        Microop(kind, [reg(dst), reg(src)]), Microop(MicroopKind.RET, [])])
                    with patch.object(native, "_encode_alu_abs32_reg", wraps=native._encode_alu_abs32_reg) as emit:
                        code, _ = native._encode_function(fn, {}, layout)
                        self.assertEqual(emit.call_count, 1)
                        _, _, hw, addr = emit.call_args.args
                        self.assertEqual(hw, 11)
                        self.assertEqual(addr, layout.scratch_addr(dst if dst >= 16 else src))
                    baseline = bytearray()
                    mapping, plan = native._resolve_regs_with_layout(baseline, [dst, src], [dst], layout)
                    native._encode_alu_rr(baseline, 0x01, mapping.get(dst, dst), mapping.get(src, src))
                    native._finish_regs_with_layout(baseline, plan, layout)
                    self.assertLess(8, len(baseline))

    def test_mixed_alu_native_parity_and_live_flags(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for kind in (MicroopKind.ADD_R, MicroopKind.SUB_R, MicroopKind.AND_R,
                     MicroopKind.OR_R, MicroopKind.XOR_R):
            for dst, src in ((20, 11), (11, 20)):
                fn = MicroopFn(name="alu", microops=[
                    Microop(MicroopKind.LOAD_IMM, [reg(20), Operand.imm(0x123456789)]),
                    Microop(MicroopKind.LOAD_IMM, [reg(11), Operand.imm(0x55)]),
                    Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
                    Microop(kind, [reg(dst), reg(src)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(CC_EQ)]),
                    Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(37)]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.MOV_R, [reg(0), reg(dst)]),
                    Microop(MicroopKind.RET, []),
                ])
                crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                    MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
                ])
                for arg in (0, 1):
                    with self.subTest(kind=kind, dst=dst, src=src, arg=arg):
                        self.assertEqual(_run_materialized_native(crate, "alu", [arg]),
                                         run_dropin_crate(crate, "alu", [arg]))

    def test_mixed_alu_rsp_source_and_zero_update(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        fn = MicroopFn(name="rsp", microops=[
            Microop(MicroopKind.LOAD_IMM, [reg(16), Operand.imm(0)]),
            Microop(MicroopKind.ADD_R, [reg(4), reg(16)]),
            Microop(MicroopKind.MOV_R, [reg(17), reg(4)]),
            Microop(MicroopKind.SUB_R, [reg(17), reg(4)]),
            Microop(MicroopKind.MOV_R, [reg(0), reg(17)]),
            Microop(MicroopKind.CMP_R, [reg(0), Operand.imm(0), Operand.imm(64)]),
            Microop(MicroopKind.RET, []),
        ])
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
        ])
        self.assertEqual(_run_materialized_native(crate, "rsp", []), 0)
        self.assertEqual(run_dropin_crate(crate, "rsp", []), 0)

    def test_virtual_alu_immediate_encoding_and_layout(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            for dst in range(16, 21):
                for imm in (-0x80000000, -129, -128, 0, 127, 128, 0x7FFFFFFF):
                    for ext in (0, 1, 4, 5, 6):
                        with self.subTest(layout=layout.os_profile, dst=dst, imm=imm, ext=ext):
                            code = bytearray()
                            native._encode_alu_abs32_imm(code, ext, layout.scratch_addr(dst), imm)
                            self.assertEqual(len(code), 9 if -128 <= imm <= 127 else 12)
                            self.assertEqual(struct.unpack_from("<I", code, 4)[0], layout.scratch_addr(dst))
                            baseline = bytearray()
                            mapping, plan = native._resolve_regs_with_layout(baseline, [dst], [dst], layout)
                            native._encode_alu_ri_with_layout(baseline, ext, mapping[dst], imm, layout)
                            native._finish_regs_with_layout(baseline, plan, layout)
                            self.assertLess(len(code), len(baseline))

    def test_virtual_alu_immediate_native_parity_and_flags(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for kind in (MicroopKind.ADD_R, MicroopKind.SUB_R, MicroopKind.AND_R,
                     MicroopKind.OR_R, MicroopKind.XOR_R):
            for imm in (-0x80000001, -0x80000000, -129, -128, 0, 127, 128, 0x7FFFFFFF, 0x80000000):
                fn = MicroopFn(name="alu", microops=[
                    Microop(MicroopKind.LOAD_IMM, [reg(20), Operand.imm(0x123456789)]),
                    Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
                    Microop(kind, [reg(20), Operand.imm(imm)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(6), Operand.cond(CC_EQ)]),
                    Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(37)]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.MOV_R, [reg(0), reg(20)]),
                    Microop(MicroopKind.RET, []),
                ])
                crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                    MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
                ])
                for arg in (0, 1):
                    with self.subTest(kind=kind, imm=imm, arg=arg):
                        self.assertEqual(_run_materialized_native(crate, "alu", [arg]),
                                         run_dropin_crate(crate, "alu", [arg]))

    def test_virtual_immediate_store_boundaries_and_layout(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        cases = ((0, True), (0x7FFFFFFF, True), (0x80000000, False),
                 (0xFFFFFFFF, False), (0x100000000, False),
                 (-0x80000000, True), (-0x80000001, False), (-1, True),
                 (0xFFFFFFFFFFFFFFFF, True))
        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            for dst in range(16, 21):
                for value, direct in cases:
                    with self.subTest(layout=layout.os_profile, dst=dst, value=value):
                        fn = MicroopFn(name="imm", microops=[
                            Microop(MicroopKind.LOAD_IMM, [reg(dst), Operand.imm(value)]),
                            Microop(MicroopKind.RET, []),
                        ])
                        code, _ = native._encode_function(fn, {}, layout)
                        if direct:
                            self.assertEqual(len(code), 13)
                            self.assertEqual(code[:4], bytes.fromhex("48c70425"))
                            self.assertEqual(struct.unpack_from("<I", code, 4)[0], layout.scratch_addr(dst))
                            self.assertEqual(struct.unpack_from("<I", code, 8)[0], value & 0xFFFFFFFF)
                            baseline = bytearray()
                            mapping, plan = native._resolve_regs_with_layout(baseline, [], [dst], layout)
                            native._emit_mov_r64_imm64(baseline, mapping[dst], value)
                            native._finish_regs_with_layout(baseline, plan, layout)
                            self.assertLess(len(code) - 1, len(baseline))
                        else:
                            self.assertGreater(len(code), 13)

    def test_virtual_immediate_store_native_parity_and_flags(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for value in (0, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
                      -0x80000000, -0x80000001, -1, 0x8000000000000000):
            fn = MicroopFn(name="imm", microops=[
                Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
                Microop(MicroopKind.LOAD_IMM, [reg(20), Operand.imm(value)]),
                Microop(MicroopKind.BR_IF, [Operand.label(5), Operand.cond(CC_EQ)]),
                Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(1)]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.MOV_R, [reg(0), reg(20)]),
                Microop(MicroopKind.RET, []),
            ])
            crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
            ])
            for arg in (0, 1):
                with self.subTest(value=value, arg=arg):
                    self.assertEqual(_run_materialized_native(crate, "imm", [arg]),
                                     run_dropin_crate(crate, "imm", [arg]))

    def test_direct_virtual_mov_layout_and_size(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        fn = MicroopFn(name="moves", microops=[
            Microop(MicroopKind.MOV_R, [reg(20), reg(11)]),
            Microop(MicroopKind.MOV_R, [reg(10), reg(20)]),
            Microop(MicroopKind.MOV_R, [reg(20), reg(20)]),
            Microop(MicroopKind.RET, []),
        ])
        for layout in (native._LINUX_LAYOUT, native._MANTLEOS_LAYOUT):
            code, _ = native._encode_function(fn, {}, layout)
            self.assertEqual(len(code), 17)  # two 8-byte transfers and RET
            address = layout.scratch_addr(20)
            self.assertEqual(struct.unpack_from("<I", code, 4)[0], address)
            self.assertEqual(struct.unpack_from("<I", code, 12)[0], address)

    def test_direct_virtual_mov_rsp_and_flags_parity(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        fn = MicroopFn(name="moves", microops=[
            Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
            Microop(MicroopKind.MOV_R, [reg(20), reg(4)]),
            Microop(MicroopKind.MOV_R, [reg(4), reg(20)]),
            Microop(MicroopKind.MOV_R, [reg(16), reg(11)]),
            Microop(MicroopKind.MOV_R, [reg(10), reg(16)]),
            Microop(MicroopKind.MOV_R, [reg(17), reg(16)]),
            Microop(MicroopKind.BR_IF, [Operand.label(9), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(1)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(2)]),
            Microop(MicroopKind.RET, []),
        ])
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
        ])
        for arg, expected in ((0, 2), (1, 1)):
            self.assertEqual(_run_materialized_native(crate, "moves", [arg]), expected)
            self.assertEqual(run_dropin_crate(crate, "moves", [arg]), expected)

    def test_compact_mov_immediate_boundaries(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        cases = (
            (0, 5), (0x7FFFFFFF, 5), (0x80000000, 5), (0xFFFFFFFF, 5),
            (0x100000000, 10), (0xFFFFFFFF7FFFFFFF, 10),
            (-0x80000000, 7), (-1, 7), (0xFFFFFFFFFFFFFFFF, 7),
        )
        for value, low_size in cases:
            for hw_reg in (0, 4, 7, 8, 15):
                with self.subTest(value=value, reg=hw_reg):
                    code = bytearray()
                    native._emit_mov_r64_imm64(code, hw_reg, value)
                    self.assertEqual(len(code), low_size + int(low_size == 5 and hw_reg >= 8))

    def test_compact_mov_immediate_native_parity_and_flags(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        for value in (0, 0xFFFFFFFF, 0x100000000, -0x80000000, -1, 0x8000000000000000):
            fn = MicroopFn(name="imm", microops=[
                Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
                Microop(MicroopKind.LOAD_IMM, [reg(16), Operand.imm(value)]),
                Microop(MicroopKind.LOAD_IMM, [reg(8), Operand.imm(value)]),
                Microop(MicroopKind.BR_IF, [Operand.label(5), Operand.cond(CC_EQ)]),
                Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(0)]),
                Microop(MicroopKind.MOV_R, [reg(0), reg(16)]),
                Microop(MicroopKind.RET, []),
            ])
            crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
                MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
            ])
            for arg in (0, 1):
                with self.subTest(value=value, arg=arg):
                    self.assertEqual(_run_materialized_native(crate, "imm", [arg]),
                                     run_dropin_crate(crate, "imm", [arg]))

    def test_local_branch_relaxation_boundaries_and_cascade(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        nop = Microop(MicroopKind.NOP, [])
        for conditional in (False, True):
            for count, short in ((127, True), (128, False)):
                branch = Microop(MicroopKind.BR_IF, [Operand.label(count + 1), Operand.cond(CC_EQ)]) if conditional else Microop(MicroopKind.BR, [Operand.label(count + 1)])
                fn = MicroopFn(name="forward", microops=[branch] + [nop] * count)
                code, _ = native._encode_function(fn, {})
                self.assertEqual(code[0], (0x74 if conditional else 0xEB) if short else (0x0F if conditional else 0xE9))
                self.assertEqual(len(code), count + (2 if short else (6 if conditional else 5)))
            for count, short in ((126, True), (127, False)):
                branch = Microop(MicroopKind.BR_IF, [Operand.label(0), Operand.cond(CC_EQ)]) if conditional else Microop(MicroopKind.BR, [Operand.label(0)])
                fn = MicroopFn(name="backward", microops=[nop] * count + [branch])
                code, _ = native._encode_function(fn, {})
                self.assertEqual(code[count], (0x74 if conditional else 0xEB) if short else (0x0F if conditional else 0xE9))
                if short:
                    self.assertEqual(code[-1], 0x80)

        # The first branch only fits after the second one shrinks.
        fn = MicroopFn(name="cascade", microops=[
            Microop(MicroopKind.BR, [Operand.label(127)]),
            Microop(MicroopKind.BR, [Operand.label(127)]),
        ] + [nop] * 125)
        code, _ = native._encode_function(fn, {})
        self.assertEqual(code[:4], bytes((0xEB, 127, 0xEB, 125)))
        with self.assertRaises(MaterializeError):
            native._encode_function(MicroopFn(name="bad", microops=[
                Microop(MicroopKind.BR, [Operand.label(2)])]), {})

    def test_relaxed_branches_relocate_calls_and_execute(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        main = MicroopFn(name="main", microops=[
            Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
            Microop(MicroopKind.BR_IF, [Operand.label(4), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.CALL_DIRECT, [Operand.fn_ref(1)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(7)]),
            Microop(MicroopKind.RET, []),
        ])
        callee = MicroopFn(name="callee", microops=[
            Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(42)]),
            Microop(MicroopKind.RET, []),
        ])
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[main, callee], data_segment=DataSegment(data=b""))
        ])
        for arg, expected in ((0, 7), (1, 42), (-1, 42)):
            self.assertEqual(_run_materialized_native(crate, "main", [arg]), expected)
            self.assertEqual(run_dropin_crate(crate, "main", [arg]), expected)

    def test_relaxed_backward_loop_matches_oracle(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        fn = MicroopFn(name="sum", microops=[
            Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(0)]),
            Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
            Microop(MicroopKind.BR_IF, [Operand.label(6), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.ADD_R, [reg(0), reg(7)]),
            Microop(MicroopKind.SUB_R, [reg(7), Operand.imm(1)]),
            Microop(MicroopKind.BR, [Operand.label(1)]),
            Microop(MicroopKind.RET, []),
        ])
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
        ])
        for arg in (0, 1, 5, 31):
            self.assertEqual(_run_materialized_native(crate, "sum", [arg]),
                             run_dropin_crate(crate, "sum", [arg]))

    def test_grouped_alu_flag_guards(self) -> None:
        from ubeloer_primitives.self_compiler.mom import native_materialize as native

        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        # A branch can enter the second ALU directly. The following contiguous
        # ALUs may share a guard, including an operation on a virtual GPR.
        ops = [
            Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(0), Operand.imm(64)]),
            Microop(MicroopKind.BR_IF, [Operand.label(3), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.ADD_R, [reg(7), Operand.imm(3)]),
            Microop(MicroopKind.XOR_R, [reg(16), Operand.imm(11)]),
            Microop(MicroopKind.SUB_R, [reg(7), Operand.imm(2)]),
            Microop(MicroopKind.OR_R, [reg(7), Operand.imm(1)]),
            Microop(MicroopKind.BR_IF, [Operand.label(8), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(99)]),
            Microop(MicroopKind.RET, []),
        ]
        fn = MicroopFn(name="guard_group", microops=ops)
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
        ])
        with patch.object(native, "_emit_save_flags_with_layout", wraps=native._emit_save_flags_with_layout) as saves:
            grouped, _ = native._encode_function(fn, {0: fn.name})
            self.assertEqual(saves.call_count, 2)
        with patch.object(native, "_grouped_flag_edges", return_value=set()):
            with patch.object(native, "_emit_save_flags_with_layout", wraps=native._emit_save_flags_with_layout) as saves:
                baseline, _ = native._encode_function(fn, {0: fn.name})
                self.assertEqual(saves.call_count, 4)
        self.assertLess(len(grouped), len(baseline))
        for arg in (0, 1, -1, 7):
            with self.subTest(arg=arg):
                self.assertEqual(_run_materialized_native(crate, fn.name, [arg]),
                                 run_dropin_crate(crate, fn.name, [arg]))

    def test_grouped_alu_guard_preserves_red_zone(self) -> None:
        reg = lambda i: Operand.reg(PhysReg(RegClass.GPR, i))
        rsp = PhysReg(RegClass.GPR, 4)
        ops = [
            Microop(MicroopKind.LOAD_IMM, [reg(8), Operand.imm(12345)]),
            Microop(MicroopKind.STORE_R, [Operand.mem(rsp, -8), reg(8), Operand.imm(8)]),
            Microop(MicroopKind.CMP_R, [reg(7), Operand.imm(5), Operand.imm(64)]),
            Microop(MicroopKind.ADD_R, [reg(7), Operand.imm(3)]),
            Microop(MicroopKind.XOR_R, [reg(7), Operand.imm(7)]),
            Microop(MicroopKind.BR_IF, [Operand.label(8), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.LOAD_IMM, [reg(0), Operand.imm(0)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_R, [reg(0), Operand.mem(rsp, -8), Operand.imm(8)]),
            Microop(MicroopKind.RET, []),
        ]
        fn = MicroopFn(name="group_red_zone", microops=ops)
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[
            MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
        ])
        for arg, expected in ((5, 12345), (6, 0)):
            self.assertEqual(_run_materialized_native(crate, fn.name, [arg]), expected)
            self.assertEqual(run_dropin_crate(crate, fn.name, [arg]), expected)

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_lifted_windows_pe32plus_executes_natively_on_linux_host(self) -> None:
        """Lift a real Windows PE32+ x64 binary (Win64 ABI + 6 args + shadow space +
        .rdata lookup tables + mutable .data global + internal calls + loops) to MOM,
        materialize to native Linux x86-64 ELF64, execute directly on the host CPU,
        and verify bit-exact 64-bit parity with the MOM interpreter oracle."""
        c_code = """
        #include <stdint.h>

        static const int64_t WEIGHTS[4] = { 5, -3, 9, 13 };
        static int64_t g_acc = 17;

        __attribute__((noinline))
        int64_t win_helper(int64_t a, int64_t b) {
            return (a * 31) ^ (b + 11);
        }

        int64_t win_six_args_native(
            int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, int64_t f
        ) {
            int64_t dot = a * WEIGHTS[0] + b * WEIGHTS[1] + c * WEIGHTS[2] + d * WEIGHTS[3];
            int64_t h = win_helper(e, f);
            g_acc += (e - f);
            return dot + h + g_acc;
        }

        int64_t win_fib_acc(int64_t n) {
            int64_t a = 0, b = 1;
            for (int64_t i = 0; i < n; i++) {
                int64_t t = a + b;
                a = b;
                b = t;
            }
            g_acc += a;
            return g_acc;
        }
        """
        for opt in ("O0", "O2"):
            with self.subTest(opt=opt):
                pe_bytes = _compile_win64_c_to_pe(c_code, opt, pic=True)
                _, crate = lift_dropin_binary(pe_bytes, module_name=f"win_nat_{opt}")
                self.assertEqual(crate.target, Target.X86_64Windows)

                for args in ([2, 3, 4, 5, 19, 7], [-5, 8, -2, 11, 100, -40]):
                    oracle = run_dropin_crate(crate, "win_six_args_native", args)
                    native = _run_materialized_native(crate, "win_six_args_native", args)
                    self.assertEqual(native, oracle, f"Win64 native mismatch opt={opt} args={args}")

                for n in (0, 1, 10, 20):
                    oracle = run_dropin_crate(crate, "win_fib_acc", [n])
                    native = _run_materialized_native(crate, "win_fib_acc", [n])
                    self.assertEqual(native, oracle, f"Win64 fib mismatch opt={opt} n={n}")

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for SysV native vs MOM parity")
    def test_lifted_linux_elf64_executes_natively_on_linux_host(self) -> None:
        """Independently verify System V ABI (7 args including stack arg) from Linux ELF64."""
        c_code = """
        #include <stdint.h>

        static const uint64_t K[4] = { 0x1111ULL, 0x2222ULL, 0x3333ULL, 0x4444ULL };

        int64_t sysv_seven_args(
            int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, int64_t f, int64_t g
        ) {
            return (a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7) ^ (int64_t)K[g & 3];
        }
        """
        elf_bytes = _compile_linux_elf_obj(c_code, "O2")
        _, crate = lift_dropin_binary(elf_bytes, module_name="sysv_nat")
        self.assertEqual(crate.target, Target.X86_64Linux)
        args = [1, 2, 3, 4, 5, 6, 7]
        oracle = run_dropin_crate(crate, "sysv_seven_args", args)
        native = _run_materialized_native(crate, "sysv_seven_args", args)
        self.assertEqual(native, oracle)

    def test_pe32plus_dir64_relocated_pointer_executes_natively(self) -> None:
        """Verify a DIR64-relocated pointer table in a PE32+ binary dereferences
        correctly at GLOBAL_DATA_BASE during native host CPU execution."""
        image_base = 0x7FF600000000
        rdata = struct.pack("<QQq", image_base + 0x2010, 0, 0x0123456789ABCDEF)
        disp = struct.pack("<i", 0x2000 - 0x1007)
        code = bytes([0x48, 0x8B, 0x05]) + disp + bytes([0x48, 0x8B, 0x00, 0xC3])
        pe_bytes = build_minimal_pe32plus(
            code, exports={}, entry_offset=0, rdata_bytes=rdata,
            reloc_dir64_rvas=[0x2000], image_base=image_base,
        )
        crate = lift_pe32plus_to_mom(pe_bytes, module_name="dir64_native")
        native = _run_materialized_native(crate, "_entry", [])
        self.assertEqual(native, 0x0123456789ABCDEF)

    def test_large_imm_alu_on_virtual_gprs_preserves_live_r10_and_r11(self) -> None:
        """Regression for scratch save-slot collision: >signed-32-bit ADD/SUB/AND/OR/XOR
        immediates on virtual GPR16..19 must not corrupt unrelated live R10/R11 values."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        r10 = Operand.reg(PhysReg(RegClass.GPR, 10))
        r11 = Operand.reg(PhysReg(RegClass.GPR, 11))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))
        g18 = Operand.reg(PhysReg(RegClass.GPR, 18))
        g19 = Operand.reg(PhysReg(RegClass.GPR, 19))

        mops = [
            # Seed live host R10 and R11 with distinct 64-bit sentinels
            Microop(MicroopKind.LOAD_IMM, [r10, Operand.imm(0x1111222233334444)]),
            Microop(MicroopKind.LOAD_IMM, [r11, Operand.imm(0x5555666677778888)]),
            # Seed virtual scratch GPR16..19
            Microop(MicroopKind.LOAD_IMM, [g16, Operand.imm(0x0000000100000010)]),
            Microop(MicroopKind.LOAD_IMM, [g17, Operand.imm(0x0000000200000020)]),
            Microop(MicroopKind.LOAD_IMM, [g18, Operand.imm(0x0000000300000030)]),
            Microop(MicroopKind.LOAD_IMM, [g19, Operand.imm(0x0000000400000040)]),
            # Exercise all 5 >signed-32-bit ALU immediate paths on virtual GPR16..19
            Microop(MicroopKind.ADD_R, [g16, Operand.imm(0x0000000100000001)]),
            Microop(MicroopKind.SUB_R, [g17, Operand.imm(0x00000000FFFFFFFF)]),
            Microop(MicroopKind.AND_R, [g18, Operand.imm(0x00000000FFFFFFFF)]),
            Microop(MicroopKind.OR_R,  [g19, Operand.imm(0x0000000100000005)]),
            Microop(MicroopKind.XOR_R, [g16, Operand.imm(0x0000000200000007)]),
            # Fold GPR16..19 + live R10 + live R11 into RAX; any corruption changes RAX
            Microop(MicroopKind.MOV_R, [rax, g16]),
            Microop(MicroopKind.ADD_R, [rax, g17]),
            Microop(MicroopKind.XOR_R, [rax, g18]),
            Microop(MicroopKind.ADD_R, [rax, g19]),
            Microop(MicroopKind.XOR_R, [rax, r10]),
            Microop(MicroopKind.ADD_R, [rax, r11]),
            Microop(MicroopKind.RET, []),
        ]
        fn = MicroopFn(name="vreg_imm64", microops=mops)
        mod = MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[mod])

        oracle = run_dropin_crate(crate, "vreg_imm64", [])
        native = _run_materialized_native(crate, "vreg_imm64", [])
        self.assertEqual(native, oracle)

    def test_flag_inert_shl_and_alu_preserve_prior_cmp_flags(self) -> None:
        """2-operand SHL_R / ALU ops are flag-inert in the MOM oracle and must
        preserve prior CMP_R/TEST_R flags natively; lifted x86-64 shifts (3-op
        SHL_R with width) update flags on non-zero count per x86-64 semantics."""
        # Lifted x86-64: cmp rdi, 1; shl rdi, 1; je +6; mov eax, 2; ret; mov eax, 1; ret
        # On real x86-64, shl rdi, 1 overwrites ZF from cmp rdi, 1:
        #   rdi=1 -> 2 (ZF=0 -> 2), rdi=2 -> 4 (ZF=0 -> 2), rdi=0 -> 0 (ZF=1 -> 1).
        repro_code = bytes.fromhex("4883ff0148d1e77406b802000000c3b801000000c3")
        fn = lift_function_bytes(
            fn_name="repro_shl_flags",
            code=repro_code,
            fn_section_offset=0,
            fn_ids_by_name={"repro_shl_flags": 0},
            fn_ids_by_section_off={0: 0},
            relocs_by_sec_off={},
            data_sym_addrs={},
        )
        mod = MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[mod])
        for arg, expected in ((1, 2), (2, 2), (0, 1)):
            oracle = run_dropin_crate(crate, "repro_shl_flags", [arg])
            native = _run_materialized_native(crate, "repro_shl_flags", [arg])
            self.assertEqual(oracle, expected)
            self.assertEqual(native, oracle, f"lifted shift flag mismatch for arg={arg}")

        # Hand-authored 2-operand SHL_R remains flag-inert and must preserve CMP_R flags.
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        mops_2op = [
            Microop(MicroopKind.CMP_R, [rdi, Operand.imm(1), Operand.imm(64)]),
            Microop(MicroopKind.SHL_R, [rdi, Operand.imm(1)]),
            Microop(MicroopKind.BR_IF, [Operand.label(5), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(2)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(1)]),
            Microop(MicroopKind.RET, []),
        ]
        crate_2op = MicroopCrate(
            name="c_2op",
            target=Target.X86_64Linux,
            modules=[MicroopModule(
                name="m",
                functions=[MicroopFn(name="shl_2op_inert", microops=mops_2op)],
                data_segment=DataSegment(data=b""),
            )],
        )
        for arg, expected in ((1, 1), (2, 2), (0, 2)):
            oracle = run_dropin_crate(crate_2op, "shl_2op_inert", [arg])
            native = _run_materialized_native(crate_2op, "shl_2op_inert", [arg])
            self.assertEqual(oracle, expected)
            self.assertEqual(native, oracle, f"2-op flag preservation mismatch for arg={arg}")

        # Also verify RSP SUB_R/ADD_R (lowered via flag-inert LEA) + XOR_R preserve live flags
        rsp = Operand.reg(PhysReg(RegClass.GPR, 4))
        mops = [
            Microop(MicroopKind.CMP_R, [rdi, Operand.imm(7), Operand.imm(64)]),
            Microop(MicroopKind.SUB_R, [rsp, Operand.imm(16)]),
            Microop(MicroopKind.XOR_R, [rdi, Operand.imm(0xFF)]),
            Microop(MicroopKind.ADD_R, [rsp, Operand.imm(16)]),
            Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(99)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(42)]),
            Microop(MicroopKind.RET, []),
        ]
        fn2 = MicroopFn(name="rsp_flags", microops=mops)
        crate2 = MicroopCrate(
            name="c2", target=Target.X86_64Linux,
            modules=[MicroopModule(name="m", functions=[fn2], data_segment=DataSegment(data=b""))],
        )
        for arg in (7, 8):
            self.assertEqual(
                _run_materialized_native(crate2, "rsp_flags", [arg]),
                run_dropin_crate(crate2, "rsp_flags", [arg]),
            )

    def test_red_zone_preserved_across_flag_guarded_alu(self) -> None:
        """Regression for OpenCode re-review dc72 / Codex blocker ae85:
        store a sentinel at [RSP-8] (SysV red zone), keep CMP_R flags live across
        flag-inert ALU/SHL ops, branch on those flags, and read [RSP-8] back."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))
        rsp_reg = PhysReg(RegClass.GPR, 4)
        mops = [
            # Store 64-bit sentinel into SysV red zone [RSP - 8]
            Microop(MicroopKind.LOAD_IMM, [r8, Operand.imm(0x1122334455667700)]),
            Microop(MicroopKind.STORE_R, [Operand.mem(rsp_reg, -8), r8, Operand.imm(8)]),
            # Set flags via CMP_R, then run flag-inert SHL_R + ADD_R while flags are live
            Microop(MicroopKind.CMP_R, [rdi, Operand.imm(5), Operand.imm(64)]),
            Microop(MicroopKind.SHL_R, [rdi, Operand.imm(1)]),
            Microop(MicroopKind.ADD_R, [rdi, Operand.imm(3)]),
            Microop(MicroopKind.BR_IF, [Operand.label(8), Operand.cond(CC_EQ)]),
            # Not-equal path: read [RSP - 8] + 1
            Microop(MicroopKind.LOAD_R, [rax, Operand.mem(rsp_reg, -8), Operand.imm(8)]),
            Microop(MicroopKind.ADD_R, [rax, Operand.imm(1)]),
            Microop(MicroopKind.RET, []),
            # Equal path (label 8 -> wait, index 9!):
        ]
        # Fix target label index cleanly:
        mops[5] = Microop(MicroopKind.BR_IF, [Operand.label(9), Operand.cond(CC_EQ)])
        mops.extend([
            # Equal path (index 9): read [RSP - 8] + rdi (proving both red-zone and SHL/ADD result)
            Microop(MicroopKind.LOAD_R, [rax, Operand.mem(rsp_reg, -8), Operand.imm(8)]),
            Microop(MicroopKind.ADD_R, [rax, rdi]),
            Microop(MicroopKind.RET, []),
        ])
        fn = MicroopFn(name="red_zone_flags", microops=mops)
        crate = MicroopCrate(
            name="rz", target=Target.X86_64Linux,
            modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
        )
        for arg, expected in ((5, 0x1122334455667700 + 13), (6, 0x1122334455667700 + 1)):
            oracle = run_dropin_crate(crate, "red_zone_flags", [arg])
            native = _run_materialized_native(crate, "red_zone_flags", [arg])
            self.assertEqual(oracle, expected)
            self.assertEqual(native, oracle, f"red-zone/flag mismatch for arg={arg}")

    def test_call_direct_preserves_and_propagates_flags_across_callees(self) -> None:
        """Regression for OpenCode re-review b075 / Codex blocker ddf6:
        1) Exact reproducer: caller flags survive SHL_R + CALL_DIRECT to a RET-only callee.
        2) Caller flags survive CALL_DIRECT to a callee that runs flag-inert ALU ops.
        3) Callee CMP_R flags survive trailing ALU ops and are observed by caller BR_IF."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))

        callee_ret = MicroopFn(name="callee_ret", microops=[Microop(MicroopKind.RET, [])])
        callee_alu = MicroopFn(
            name="callee_alu",
            microops=[
                Microop(MicroopKind.LOAD_IMM, [r8, Operand.imm(1)]),
                Microop(MicroopKind.SHL_R, [r8, Operand.imm(2)]),
                Microop(MicroopKind.ADD_R, [r8, Operand.imm(5)]),
                Microop(MicroopKind.RET, []),
            ],
        )
        callee_sets_flags = MicroopFn(
            name="callee_sets_flags",
            microops=[
                Microop(MicroopKind.CMP_R, [rdi, Operand.imm(7), Operand.imm(64)]),
                Microop(MicroopKind.ADD_R, [rdi, Operand.imm(1)]),
                Microop(MicroopKind.RET, []),
            ],
        )
        # Exact OpenCode reproducer (fn_id 0 = callee_ret)
        caller_repro = MicroopFn(
            name="caller_repro",
            microops=[
                Microop(MicroopKind.CMP_R, [rdi, Operand.imm(7), Operand.imm(64)]),
                Microop(MicroopKind.SHL_R, [rax, Operand.imm(1)]),
                Microop(MicroopKind.CALL_DIRECT, [Operand.fn_ref(0)]),
                Microop(MicroopKind.BR_IF, [Operand.label(6), Operand.cond(CC_EQ)]),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(2)]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(1)]),
                Microop(MicroopKind.RET, []),
            ],
        )
        # Caller calling ALU-doing callee_alu (fn_id 1) while flags are live
        caller_alu = MicroopFn(
            name="caller_alu",
            microops=[
                Microop(MicroopKind.CMP_R, [rdi, Operand.imm(7), Operand.imm(64)]),
                Microop(MicroopKind.CALL_DIRECT, [Operand.fn_ref(1)]),
                Microop(MicroopKind.BR_IF, [Operand.label(5), Operand.cond(CC_EQ)]),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(20)]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(10)]),
                Microop(MicroopKind.RET, []),
            ],
        )
        # Caller observing flags updated by callee_sets_flags (fn_id 2)
        caller_observes_callee = MicroopFn(
            name="caller_observes_callee",
            microops=[
                Microop(MicroopKind.CMP_R, [rdi, Operand.imm(999), Operand.imm(64)]),
                Microop(MicroopKind.CALL_DIRECT, [Operand.fn_ref(2)]),
                Microop(MicroopKind.BR_IF, [Operand.label(5), Operand.cond(CC_EQ)]),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(200)]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(100)]),
                Microop(MicroopKind.RET, []),
            ],
        )

        mod = MicroopModule(
            name="m",
            functions=[callee_ret, callee_alu, callee_sets_flags, caller_repro, caller_alu, caller_observes_callee],
            data_segment=DataSegment(data=b""),
        )
        crate = MicroopCrate(name="call_flags", target=Target.X86_64Linux, modules=[mod])

        for fn_name, arg, expected in (
            ("caller_repro", 8, 2),
            ("caller_repro", 7, 1),
            ("caller_alu", 8, 20),
            ("caller_alu", 7, 10),
            ("caller_observes_callee", 7, 100),
            ("caller_observes_callee", 8, 200),
        ):
            oracle = run_dropin_crate(crate, fn_name, [arg])
            native = _run_materialized_native(crate, fn_name, [arg])
            self.assertEqual(oracle, expected, f"{fn_name}({arg}) oracle")
            self.assertEqual(native, oracle, f"{fn_name}({arg}) native vs oracle")

    def test_explicit_data_segment_data_base_honored_and_overlap_rejected(self) -> None:
        """Regression for OpenCode review blocker #2: honor DataSegment.data_base
        (both page-aligned and non-page-aligned ET_EXEC vaddrs) and reject overlaps."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))
        for custom_base in (0x601000, 0x402120):
            with self.subTest(data_base=hex(custom_base)):
                ds = DataSegment(data=struct.pack("<q", 1000))
                ds.data_base = custom_base
                mops = [
                    Microop(MicroopKind.LOAD_IMM, [r8, Operand.imm(custom_base)]),
                    Microop(MicroopKind.LOAD_R, [rax, Operand.mem(PhysReg(RegClass.GPR, 8), 0), Operand.imm(8)]),
                    Microop(MicroopKind.ADD_R, [rax, rdi]),
                    Microop(MicroopKind.STORE_R, [Operand.mem(PhysReg(RegClass.GPR, 8), 0), rax, Operand.imm(8)]),
                    Microop(MicroopKind.LOAD_R, [rax, Operand.mem(PhysReg(RegClass.GPR, 8), 0), Operand.imm(8)]),
                    Microop(MicroopKind.RET, []),
                ]
                fn = MicroopFn(name="et_exec_data", microops=mops)
                crate = MicroopCrate(
                    name="et_exec", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=ds)],
                )
                self.assertEqual(_run_materialized_native(crate, "et_exec_data", [23]), 1023)

        # Overlapping data_base with CODE_VADDR or FS_TLS_BASE must fail closed
        for bad_base in (CODE_VADDR, FS_TLS_BASE):
            ds_bad = DataSegment(data=struct.pack("<q", 1))
            ds_bad.data_base = bad_base
            fn_noop = MicroopFn(name="f", microops=[Microop(MicroopKind.RET, [])])
            crate_bad = MicroopCrate(
                name="bad", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn_noop], data_segment=ds_bad)],
            )
            with self.assertRaisesRegex(MaterializeError, "overlaps"):
                materialize_crate_to_elf64(crate_bad, "f")

    def test_fs_and_gs_tls_stack_canary_materialization(self) -> None:
        """Regression for OpenCode review blocker #3: synthetic FS_TLS_BASE and
        GS_TLS_BASE zero-initialized pages support lifted stack-canary sequences."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsp = Operand.reg(PhysReg(RegClass.GPR, 4))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))
        mops = [
            Microop(MicroopKind.SUB_R, [rsp, Operand.imm(16)]),
            # Prologue: read stack canary from [FS_TLS_BASE + 0x28] (zero-initialized) -> [rsp+8]
            Microop(MicroopKind.LOAD_IMM, [g16, Operand.imm(FS_TLS_BASE)]),
            Microop(MicroopKind.LOAD_R, [g17, Operand.mem(PhysReg(RegClass.GPR, 16), 0x28), Operand.imm(8)]),
            Microop(MicroopKind.STORE_R, [Operand.mem(PhysReg(RegClass.GPR, 4), 8), g17, Operand.imm(8)]),
            # Body: write rdi into [GS_TLS_BASE + 0x10] and read it back into rax
            Microop(MicroopKind.LOAD_IMM, [g16, Operand.imm(GS_TLS_BASE)]),
            Microop(MicroopKind.STORE_R, [Operand.mem(PhysReg(RegClass.GPR, 16), 0x10), rdi, Operand.imm(8)]),
            Microop(MicroopKind.LOAD_R, [rax, Operand.mem(PhysReg(RegClass.GPR, 16), 0x10), Operand.imm(8)]),
            # Epilogue: verify [rsp+8] == [FS_TLS_BASE + 0x28]
            Microop(MicroopKind.LOAD_IMM, [g16, Operand.imm(FS_TLS_BASE)]),
            Microop(MicroopKind.LOAD_R, [g17, Operand.mem(PhysReg(RegClass.GPR, 16), 0x28), Operand.imm(8)]),
            Microop(MicroopKind.LOAD_R, [g16, Operand.mem(PhysReg(RegClass.GPR, 4), 8), Operand.imm(8)]),
            Microop(MicroopKind.CMP_R, [g16, g17, Operand.imm(64)]),
            Microop(MicroopKind.ADD_R, [rsp, Operand.imm(16)]),
            Microop(MicroopKind.BR_IF, [Operand.label(14), Operand.cond(CC_NE)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(-1)]),
            Microop(MicroopKind.RET, []),
        ]
        fn = MicroopFn(name="canary_fn", microops=mops)
        crate = MicroopCrate(
            name="tls_canary", target=Target.X86_64Linux,
            modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
        )
        self.assertEqual(_run_materialized_native(crate, "canary_fn", [77]), 77)

    def test_fail_closed_on_unsupported_microop_and_missing_entry(self) -> None:
        fn = MicroopFn(name="bad", microops=[Microop(kind=MicroopKind.FLOAD, operands=[])])
        mod = MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[mod])
        with self.assertRaisesRegex(MaterializeError, "unsupported MicroopKind FLOAD"):
            materialize_crate_to_elf64(crate, "bad")
        with self.assertRaisesRegex(MaterializeError, "Entry function 'missing' not found"):
            materialize_crate_to_elf64(crate, "missing")

    def test_rotate_all_widths_imm_and_reg_parity(self) -> None:
        """ROL_R / ROR_R parity vs MicroopInterpreter across widths 1/2/4/8,
        immediate + CL + arbitrary GPR + virtual GPR counts, dst==RCX, and
        low-byte REX registers (SIL/DIL/R12B)."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rcx = Operand.reg(PhysReg(RegClass.GPR, 1))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r12 = Operand.reg(PhysReg(RegClass.GPR, 12))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))
        seed = 0xDEADBEEFCAFEBABE

        def _check(label: str, mops: list[Microop], args: list[int]) -> None:
            fn = MicroopFn(name="rot_fn", microops=mops)
            crate = MicroopCrate(
                name="rot_test", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
            )
            interp = MicroopInterpreter()
            oracle = interp.run(crate, entry="rot_fn", args=args)
            native = _run_materialized_native(crate, "rot_fn", args)
            self.assertEqual(native, oracle, f"{label}: native={hex(native & 0xFFFFFFFFFFFFFFFF)} oracle={hex(oracle & 0xFFFFFFFFFFFFFFFF)}")

        # 1. Immediate counts across widths 1, 2, 4, 8 (including 0, 32, 64, 255)
        for kind in (MicroopKind.ROL_R, MicroopKind.ROR_R):
            for width in (1, 2, 4, 8):
                for cnt in (0, 1, 5, 32, 63, 64, 255):
                    with self.subTest(kind=kind.name, width=width, imm=cnt):
                        _check(
                            f"{kind.name}_w{width}_imm{cnt}",
                            [
                                Microop(MicroopKind.MOV_R, [rax, rdi]),
                                Microop(kind, [rax, Operand.imm(cnt), Operand.imm(width)]),
                                Microop(MicroopKind.RET, []),
                            ],
                            [seed],
                        )

        # 2. Register counts: CL, non-RCX reg (RSI), dst==RCX with non-RCX count,
        #    dst==src==RCX, low-byte REX regs (DIL/SIL/R12), and virtual GPR16/GPR17.
        for kind in (MicroopKind.ROL_R, MicroopKind.ROR_R):
            for width in (1, 2, 4, 8):
                for cnt in (0, 3, 19, 32, 65):
                    # CL count on DIL (reg 7 -> requires REX 0x40 for width=1)
                    _check(
                        f"{kind.name}_w{width}_dil_cl_{cnt}",
                        [
                            Microop(MicroopKind.MOV_R, [rcx, rsi]),
                            Microop(kind, [rdi, rcx, Operand.imm(width)]),
                            Microop(MicroopKind.MOV_R, [rax, rdi]),
                            Microop(MicroopKind.RET, []),
                        ],
                        [seed, cnt],
                    )
                    # Non-RCX count (RSI) on R12 (extended reg >= 8)
                    _check(
                        f"{kind.name}_w{width}_r12_rsi_{cnt}",
                        [
                            Microop(MicroopKind.LOAD_IMM, [rcx, Operand.imm(0x1122334455667788)]),
                            Microop(MicroopKind.MOV_R, [r12, rdi]),
                            Microop(kind, [r12, rsi, Operand.imm(width)]),
                            # Verify RCX was preserved across non-RCX rotate
                            Microop(MicroopKind.XOR_R, [r12, rcx]),
                            Microop(MicroopKind.MOV_R, [rax, r12]),
                            Microop(MicroopKind.RET, []),
                        ],
                        [seed, cnt],
                    )
                    # dst == RCX with non-RCX count (RSI)
                    _check(
                        f"{kind.name}_w{width}_rcx_rsi_{cnt}",
                        [
                            Microop(MicroopKind.MOV_R, [rcx, rdi]),
                            Microop(kind, [rcx, rsi, Operand.imm(width)]),
                            Microop(MicroopKind.MOV_R, [rax, rcx]),
                            Microop(MicroopKind.RET, []),
                        ],
                        [seed, cnt],
                    )
                    # Virtual GPR16 dst and virtual GPR17 count
                    _check(
                        f"{kind.name}_w{width}_vreg_{cnt}",
                        [
                            Microop(MicroopKind.MOV_R, [g16, rdi]),
                            Microop(MicroopKind.MOV_R, [g17, rsi]),
                            Microop(kind, [g16, g17, Operand.imm(width)]),
                            Microop(MicroopKind.MOV_R, [rax, g16]),
                            Microop(MicroopKind.RET, []),
                        ],
                        [seed, cnt],
                    )
                    # dst == RCX with virtual GPR16 count
                    _check(
                        f"{kind.name}_w{width}_rcx_vreg_{cnt}",
                        [
                            Microop(MicroopKind.MOV_R, [rcx, rdi]),
                            Microop(MicroopKind.MOV_R, [g16, rsi]),
                            Microop(kind, [rcx, g16, Operand.imm(width)]),
                            Microop(MicroopKind.MOV_R, [rax, rcx]),
                            Microop(MicroopKind.RET, []),
                        ],
                        [seed, cnt],
                    )

        # 3. Default width (2-operand form defaults to 8 bytes) & dst == src == RCX
        _check(
            "rol_default_w8_rcx_self",
            [
                Microop(MicroopKind.MOV_R, [rcx, rdi]),
                Microop(MicroopKind.ROL_R, [rcx, rcx]),
                Microop(MicroopKind.MOV_R, [rax, rcx]),
                Microop(MicroopKind.RET, []),
            ],
            [0x0123456789ABCDEF],
        )

    def test_rotate_preserves_live_flags_and_red_zone(self) -> None:
        """ROL_R/ROR_R are flag-inert in MicroopInterpreter; hardware ROL/ROR clobber
        CF/OF. Verify live CF (CC_ULT) and SysV red-zone [RSP-8] survive rotates."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rcx = Operand.reg(PhysReg(RegClass.GPR, 1))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))
        rsp_reg = PhysReg(RegClass.GPR, 4)

        # Store sentinel in SysV red zone [RSP-8], set CF via CMP_R(rdi, rsi),
        # then run ROL_R/ROR_R that would flip CF on hardware (rotating MSB=1 left by 1
        # sets CF=1, rotating LSB=0 right by 1 sets CF=0), then branch on CC_ULT (CF=1).
        mops = [
            Microop(MicroopKind.LOAD_IMM, [r8, Operand.imm(0x5A5A5A5A12345678)]),
            Microop(MicroopKind.STORE_R, [Operand.mem(rsp_reg, -8), r8, Operand.imm(8)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(0x8000000000000000)]),
            Microop(MicroopKind.LOAD_IMM, [rcx, Operand.imm(1)]),
            Microop(MicroopKind.CMP_R, [rdi, rsi, Operand.imm(64)]),
            # Hardware ROR of 0x8000...0000 by 1 clears CF (LSB=0); live CF from CMP must survive!
            Microop(MicroopKind.ROR_R, [rax, Operand.imm(1), Operand.imm(8)]),
            # Hardware ROL of 0x4000...0000 by CL=1 clears CF (MSB=0); live CF must still survive!
            Microop(MicroopKind.ROL_R, [rax, rcx, Operand.imm(8)]),
            Microop(MicroopKind.BR_IF, [Operand.label(10), Operand.cond(CC_ULT)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(100)]),
            Microop(MicroopKind.BR, [Operand.label(11)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(200)]),
            Microop(MicroopKind.LOAD_R, [r8, Operand.mem(rsp_reg, -8), Operand.imm(8)]),
            Microop(MicroopKind.ADD_R, [rax, r8]),
            Microop(MicroopKind.RET, []),
        ]
        fn = MicroopFn(name="rot_flags_rz", microops=mops)
        crate = MicroopCrate(
            name="rot_flags", target=Target.X86_64Linux,
            modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
        )
        interp = MicroopInterpreter()
        for a, b in ((3, 10), (10, 3), (7, 7)):
            oracle = interp.run(crate, entry="rot_flags_rz", args=[a, b])
            native = _run_materialized_native(crate, "rot_flags_rz", [a, b])
            self.assertEqual(native, oracle, f"args=({a},{b}) native={native} oracle={oracle}")

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_gcc_elf64_and_pe32plus_rotate_hash_native_parity(self) -> None:
        """End-to-end: GCC -O2 rotate-heavy hash kernel compiled to BOTH Linux ELF64
        and Windows PE32+ -> MOM lift -> native ELF64 materialize -> host CPU execution."""
        c_src = r"""
#include <stdint.h>

static inline uint64_t rotl64(uint64_t x, unsigned int k) {
    return (x << (k & 63)) | (x >> ((-k) & 63));
}
static inline uint32_t rotr32(uint32_t x, unsigned int k) {
    return (x >> (k & 31)) | (x << ((-k) & 31));
}

uint64_t rotate_mix(uint64_t x, uint64_t k) {
    uint64_t a = rotl64(x ^ 0x9e3779b97f4a7c15ULL, 13);
    uint64_t b = rotl64(a + 0xbf58476d1ce4e5b9ULL, (unsigned int)k);
    uint32_t lo = rotr32((uint32_t)b, 7);
    uint32_t hi = rotr32((uint32_t)(b >> 32), (unsigned int)(k + 3));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}
"""
        elf_bytes = _compile_linux_elf_obj(c_src, "O2")
        _, elf_crate = lift_dropin_binary(elf_bytes, module_name="rot_hash_elf")

        # Verify GCC actually emitted rotate instructions lifted to ROL_R/ROR_R
        all_kinds = {
            m.kind
            for mod in elf_crate.modules
            for fn in mod.functions
            for m in fn.microops
        }
        self.assertTrue(
            MicroopKind.ROL_R in all_kinds or MicroopKind.ROR_R in all_kinds,
            f"Expected ROL_R/ROR_R in lifted GCC -O2 code, got {all_kinds}",
        )

        # Also build a Windows PE32+ (-mabi=ms) binary with the exact same kernel
        pe_bytes = _compile_win64_c_to_pe(c_src, "O2", pic=True)
        _, pe_crate = lift_dropin_binary(pe_bytes, module_name="rot_hash_pe")

        for x, k in ((0, 0), (1, 5), (0x0123456789ABCDEF, 17), (0xFEDCBA9876543210, 63)):
            oracle = run_dropin_crate(elf_crate, "rotate_mix", [x, k])
            elf_native = _run_materialized_native(elf_crate, "rotate_mix", [x, k])
            pe_native = _run_materialized_native(pe_crate, "rotate_mix", [x, k])
            self.assertEqual(elf_native, oracle, f"ELF64 parity failed for ({hex(x)}, {k})")
            self.assertEqual(pe_native, oracle, f"PE32+ parity failed for ({hex(x)}, {k})")

    def test_rotate_fail_closed_and_unsupported_ops_still_rejected(self) -> None:
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rsp = Operand.reg(PhysReg(RegClass.GPR, 4))

        # Invalid widths
        for bad_w in (0, 3, 16):
            fn = MicroopFn(
                name="bad_w",
                microops=[
                    Microop(MicroopKind.ROL_R, [rax, Operand.imm(1), Operand.imm(bad_w)]),
                    Microop(MicroopKind.RET, []),
                ],
            )
            crate = MicroopCrate(
                name="c", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
            )
            with self.assertRaisesRegex(MaterializeError, "unsupported ROL_R width"):
                materialize_crate_to_elf64(crate, "bad_w")

        # Malformed operand count / non-imm width / live-flags RSP mutation
        bad_cases = [
            ("too_few", [Microop(MicroopKind.ROL_R, [rax]), Microop(MicroopKind.RET, [])], "expects 2 or 3 operands"),
            ("too_many", [Microop(MicroopKind.ROR_R, [rax, Operand.imm(1), Operand.imm(8), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "expects 2 or 3 operands"),
            ("bad_width_tag", [Microop(MicroopKind.ROL_R, [rax, Operand.imm(1), rax]), Microop(MicroopKind.RET, [])], "width operand must be imm"),
            ("bad_count_tag", [Microop(MicroopKind.ROR_R, [rax, Operand.label(0), Operand.imm(8)]), Microop(MicroopKind.RET, [])], "unsupported ROR_R count operand"),
            (
                "rsp_live_flags",
                [
                    Microop(MicroopKind.CMP_R, [rax, Operand.imm(0), Operand.imm(64)]),
                    Microop(MicroopKind.ROL_R, [rsp, Operand.imm(1), Operand.imm(8)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(3), Operand.cond(CC_EQ)]),
                    Microop(MicroopKind.RET, []),
                ],
                "cannot preserve live flags across ROL_R mutating RSP",
            ),
        ]
        for name, mops, regex in bad_cases:
            with self.subTest(case=name):
                fn = MicroopFn(name=name, microops=mops)
                crate = MicroopCrate(
                    name="c", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, name)

        # Other unsupported MOM ops must remain explicitly fail-closed
        for unsupported_kind in (
            MicroopKind.FSTORE,
            MicroopKind.FLOAD,
        ):
            with self.subTest(kind=unsupported_kind.name):
                fn = MicroopFn(
                    name="u",
                    microops=[
                        Microop(unsupported_kind, [rax, Operand.imm(1), Operand.imm(8)]),
                        Microop(MicroopKind.RET, []),
                    ],
                )
                crate = MicroopCrate(
                    name="c", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, f"unsupported MicroopKind {unsupported_kind.name}"):
                    materialize_crate_to_elf64(crate, "u")

    def test_popcnt_32_and_64_bit_reg_and_vreg_parity(self) -> None:
        """POPCNT_R parity vs MicroopInterpreter for 32/64-bit, default 2-op form,
        dst==src, extended regs R12/R13, virtual GPR16/GPR17, and 32-bit zero-extension."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r12 = Operand.reg(PhysReg(RegClass.GPR, 12))
        r13 = Operand.reg(PhysReg(RegClass.GPR, 13))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))

        def _check(label: str, mops: list[Microop], args: list[int]) -> None:
            fn = MicroopFn(name="pop_fn", microops=mops)
            crate = MicroopCrate(
                name="pop_test", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
            )
            oracle = MicroopInterpreter().run(crate, entry="pop_fn", args=args)
            native = _run_materialized_native(crate, "pop_fn", args)
            self.assertEqual(native, oracle, f"{label}: native={native} oracle={oracle}")

        values = [0, 1, 0xFFFFFFFF00000000, 0x00000000FFFFFFFF, 0xFFFFFFFFFFFFFFFF, 0xDEADBEEFCAFEBABE]
        for width in (4, 8):
            for val in values:
                with self.subTest(width=width, val=hex(val)):
                    # Seed dst with non-zero high bits to verify 32-bit zero-extension
                    _check(
                        f"popcnt_w{width}_rax_rdi",
                        [
                            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(0x1122334455667788)]),
                            Microop(MicroopKind.POPCNT_R, [rax, rdi, Operand.imm(width)]),
                            Microop(MicroopKind.RET, []),
                        ],
                        [val],
                    )
                    # Extended regs R12 <- R13
                    _check(
                        f"popcnt_w{width}_r12_r13",
                        [
                            Microop(MicroopKind.MOV_R, [r13, rdi]),
                            Microop(MicroopKind.LOAD_IMM, [r12, Operand.imm(0xAAAAAAAAAAAAAAAA)]),
                            Microop(MicroopKind.POPCNT_R, [r12, r13, Operand.imm(width)]),
                            Microop(MicroopKind.MOV_R, [rax, r12]),
                            Microop(MicroopKind.RET, []),
                        ],
                        [val],
                    )
                    # Virtual GPR16 <- GPR17
                    _check(
                        f"popcnt_w{width}_vreg",
                        [
                            Microop(MicroopKind.MOV_R, [g17, rdi]),
                            Microop(MicroopKind.LOAD_IMM, [g16, Operand.imm(0xBBBBBBBBBBBBBBBB)]),
                            Microop(MicroopKind.POPCNT_R, [g16, g17, Operand.imm(width)]),
                            Microop(MicroopKind.MOV_R, [rax, g16]),
                            Microop(MicroopKind.RET, []),
                        ],
                        [val],
                    )

        # Default 2-operand form (width=8) and dst==src
        _check(
            "popcnt_default_w8_self",
            [
                Microop(MicroopKind.MOV_R, [rax, rdi]),
                Microop(MicroopKind.POPCNT_R, [rax, rax]),
                Microop(MicroopKind.RET, []),
            ],
            [0xF0F0F0F0F0F0F0F0],
        )

    def test_popcnt_flags_and_intervening_flag_inert_op_parity(self) -> None:
        """POPCNT_R sets ZF=(src==0) and clears CF/SF/OF/PF; verify stale flags from
        prior CMP_R are overwritten and POPCNT_R flags survive an intervening ADD_R."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))

        for cc_name, cc in (
            ("EQ", CC_EQ),
            ("NE", CC_NE),
            ("ULT", CC_ULT),
            ("LT", CC_LT),
            ("P", CC_P),
            ("NP", CC_NP),
        ):
            mops = [
                # Set stale flags via CMP_R(1, 2) -> CF=1, SF=1, PF=1, ZF=0
                Microop(MicroopKind.LOAD_IMM, [r8, Operand.imm(1)]),
                Microop(MicroopKind.CMP_R, [r8, Operand.imm(2), Operand.imm(64)]),
                # POPCNT_R overwrites all flags (ZF=(rdi==0), CF=SF=OF=PF=0)
                Microop(MicroopKind.POPCNT_R, [rax, rdi, Operand.imm(8)]),
                # Intervening flag-inert ADD_R must preserve POPCNT_R flags
                Microop(MicroopKind.ADD_R, [rax, rsi]),
                Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(cc)]),
                Microop(MicroopKind.ADD_R, [rax, Operand.imm(1000)]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.ADD_R, [rax, Operand.imm(2000)]),
                Microop(MicroopKind.RET, []),
            ]
            fn = MicroopFn(name="pop_flags", microops=mops)
            crate = MicroopCrate(
                name="pop_flags_crate", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
            )
            interp = MicroopInterpreter()
            for x in (0, 1, 3, 0x8000000000000000):
                with self.subTest(cc=cc_name, x=hex(x)):
                    oracle = interp.run(crate, entry="pop_flags", args=[x, 5])
                    native = _run_materialized_native(crate, "pop_flags", [x, 5])
                    self.assertEqual(native, oracle)

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_gcc_elf64_and_pe32plus_popcnt_native_parity(self) -> None:
        """End-to-end: GCC -O2 -mpopcnt kernel compiled to BOTH Linux ELF64 and Windows
        PE32+ -> MOM lift -> native ELF64 materialize -> host CPU execution parity."""
        c_src = r"""
#include <stdint.h>

uint64_t popcnt_kernel(uint64_t a, uint64_t b) {
    uint64_t c64 = (uint64_t)__builtin_popcountll(a ^ b);
    uint32_t c32 = (uint32_t)__builtin_popcount((uint32_t)(a + b));
    return (c64 << 8) | (uint64_t)c32;
}
"""
        with tempfile.TemporaryDirectory() as td:
            c_path = Path(td) / "pop.c"
            elf_obj = Path(td) / "pop_elf.o"
            pe_obj = Path(td) / "pop_win.o"
            c_path.write_text(c_src)
            subprocess.run(
                [
                    "gcc", "-O2", "-mpopcnt", "-c",
                    "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
                    str(c_path), "-o", str(elf_obj),
                ],
                check=True,
            )
            _, elf_crate = lift_dropin_binary(elf_obj.read_bytes(), module_name="pop_elf")

            all_kinds = {
                m.kind
                for mod in elf_crate.modules
                for fn in mod.functions
                for m in fn.microops
            }
            self.assertIn(MicroopKind.POPCNT_R, all_kinds)

            subprocess.run(
                [
                    "gcc", "-O2", "-mpopcnt", "-mabi=ms", "-c",
                    "-fno-asynchronous-unwind-tables", "-fno-stack-protector",
                    str(c_path), "-o", str(pe_obj),
                ],
                check=True,
            )
            from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64
            elf_win = parse_elf64(pe_obj.read_bytes())
            text_bytes = next(s.data for s in elf_win.sections if s.name == ".text")
            pe_bytes = build_minimal_pe32plus(text_bytes, exports={"popcnt_kernel": 0}, entry_offset=0)
            pe_crate = lift_pe32plus_to_mom(pe_bytes, module_name="pop_pe")

            for a, b in ((0, 0), (0xFFFFFFFFFFFFFFFF, 0), (0x0123456789ABCDEF, 0xFEDCBA9876543210)):
                oracle = run_dropin_crate(elf_crate, "popcnt_kernel", [a, b])
                elf_native = _run_materialized_native(elf_crate, "popcnt_kernel", [a, b])
                pe_native = _run_materialized_native(pe_crate, "popcnt_kernel", [a, b])
                self.assertEqual(elf_native, oracle)
                self.assertEqual(pe_native, oracle)

    def test_popcnt_fail_closed(self) -> None:
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        bad_cases = [
            ("width_0", [Microop(MicroopKind.POPCNT_R, [rax, rax, Operand.imm(0)]), Microop(MicroopKind.RET, [])], "unsupported POPCNT_R width"),
            ("width_1", [Microop(MicroopKind.POPCNT_R, [rax, rax, Operand.imm(1)]), Microop(MicroopKind.RET, [])], "unsupported POPCNT_R width"),
            ("width_2", [Microop(MicroopKind.POPCNT_R, [rax, rax, Operand.imm(2)]), Microop(MicroopKind.RET, [])], "unsupported POPCNT_R width"),
            ("width_16", [Microop(MicroopKind.POPCNT_R, [rax, rax, Operand.imm(16)]), Microop(MicroopKind.RET, [])], "unsupported POPCNT_R width"),
            ("too_few", [Microop(MicroopKind.POPCNT_R, [rax]), Microop(MicroopKind.RET, [])], "expects 2 or 3 operands"),
            ("too_many", [Microop(MicroopKind.POPCNT_R, [rax, rax, Operand.imm(8), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "expects 2 or 3 operands"),
            ("bad_width_tag", [Microop(MicroopKind.POPCNT_R, [rax, rax, rax]), Microop(MicroopKind.RET, [])], "width operand must be imm"),
            ("bad_src_tag", [Microop(MicroopKind.POPCNT_R, [rax, Operand.imm(1), Operand.imm(8)]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
        ]
        for name, mops, regex in bad_cases:
            with self.subTest(case=name):
                fn = MicroopFn(name=name, microops=mops)
                crate = MicroopCrate(
                    name="c", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, name)

    def test_bitops_32_and_64_bit_imm_reg_vreg_parity(self) -> None:
        """BT_R/BTS_R/BTR_R/BTC_R parity vs MicroopInterpreter for 32/64-bit,
        immediate & register bit offsets (including negative/large offsets),
        extended regs R12/R13, virtual GPR16/GPR17, and CF output."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        r12 = Operand.reg(PhysReg(RegClass.GPR, 12))
        r13 = Operand.reg(PhysReg(RegClass.GPR, 13))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))
        seed = 0xDEADBEEF01234567

        def _check(label: str, mops: list[Microop], args: list[int]) -> None:
            fn = MicroopFn(name="bt_fn", microops=mops)
            crate = MicroopCrate(
                name="bt_test", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
            )
            oracle = MicroopInterpreter().run(crate, entry="bt_fn", args=args)
            native = _run_materialized_native(crate, "bt_fn", args)
            self.assertEqual(native, oracle, f"{label}: native={hex(native & 0xFFFFFFFFFFFFFFFF)} oracle={hex(oracle & 0xFFFFFFFFFFFFFFFF)}")

        for kind in (MicroopKind.BT_R, MicroopKind.BTS_R, MicroopKind.BTR_R, MicroopKind.BTC_R):
            for width in (4, 8):
                # Immediate bit offsets (check both result value and CF via BR_IF CC_ULT)
                for bit in (0, 1, 31, 32, 63, 255):
                    with self.subTest(kind=kind.name, width=width, imm=bit):
                        _check(
                            f"{kind.name}_w{width}_imm{bit}",
                            [
                                Microop(MicroopKind.MOV_R, [rax, rdi]),
                                Microop(kind, [rax, Operand.imm(bit), Operand.imm(width)]),
                                Microop(MicroopKind.BR_IF, [Operand.label(4), Operand.cond(CC_ULT)]),
                                Microop(MicroopKind.RET, []),
                                Microop(MicroopKind.XOR_R, [rax, Operand.imm(0x5555)]),
                                Microop(MicroopKind.RET, []),
                            ],
                            [seed],
                        )

                # Register bit offsets (R12/R13 and virtual GPR16/GPR17, including negative -1)
                for bit in (0, 5, 31, 32, 63, -1):
                    _check(
                        f"{kind.name}_w{width}_r12_r13_{bit}",
                        [
                            Microop(MicroopKind.MOV_R, [r12, rdi]),
                            Microop(MicroopKind.MOV_R, [r13, rsi]),
                            Microop(kind, [r12, r13, Operand.imm(width)]),
                            Microop(MicroopKind.MOV_R, [rax, r12]),
                            Microop(MicroopKind.BR_IF, [Operand.label(6), Operand.cond(CC_ULT)]),
                            Microop(MicroopKind.RET, []),
                            Microop(MicroopKind.XOR_R, [rax, Operand.imm(0x3333)]),
                            Microop(MicroopKind.RET, []),
                        ],
                        [seed, bit],
                    )
                    _check(
                        f"{kind.name}_w{width}_vreg_{bit}",
                        [
                            Microop(MicroopKind.MOV_R, [g16, rdi]),
                            Microop(MicroopKind.MOV_R, [g17, rsi]),
                            Microop(kind, [g16, g17, Operand.imm(width)]),
                            Microop(MicroopKind.MOV_R, [rax, g16]),
                            Microop(MicroopKind.BR_IF, [Operand.label(6), Operand.cond(CC_ULT)]),
                            Microop(MicroopKind.RET, []),
                            Microop(MicroopKind.XOR_R, [rax, Operand.imm(0x7777)]),
                            Microop(MicroopKind.RET, []),
                        ],
                        [seed, bit],
                    )

        # Default 2-operand form (width=8)
        _check(
            "btc_default_w8",
            [
                Microop(MicroopKind.MOV_R, [rax, rdi]),
                Microop(MicroopKind.BTC_R, [rax, Operand.imm(40)]),
                Microop(MicroopKind.RET, []),
            ],
            [seed],
        )

    def test_bitops_cf_only_flag_merge_preserves_non_cf_flags_and_red_zone(self) -> None:
        """BT/BTS/BTR/BTC update ONLY CF in MicroopInterpreter; verify prior ZF/SF/OF/PF
        from CMP_R AND SysV red zone [RSP-8] survive while CF reflects the tested bit."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdx = Operand.reg(PhysReg(RegClass.GPR, 2))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))
        rsp_reg = PhysReg(RegClass.GPR, 4)

        for cc_name, cc in (
            ("ULT", CC_ULT),
            ("EQ", CC_EQ),
            ("NE", CC_NE),
            ("LT", CC_LT),
        ):
            mops = [
                # Red-zone sentinel at [RSP-8]
                Microop(MicroopKind.LOAD_IMM, [r8, Operand.imm(0x13579BDF2468ACE0)]),
                Microop(MicroopKind.STORE_R, [Operand.mem(rsp_reg, -8), r8, Operand.imm(8)]),
                # Prior CMP_R sets ZF, SF, OF, PF, CF
                Microop(MicroopKind.CMP_R, [rdi, rsi, Operand.imm(64)]),
                # BTC_R updates CF from bit 0 of rdx while preserving non-CF flags
                Microop(MicroopKind.MOV_R, [rax, rdx]),
                Microop(MicroopKind.BTC_R, [rax, Operand.imm(0), Operand.imm(8)]),
                Microop(MicroopKind.BR_IF, [Operand.label(8), Operand.cond(cc)]),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(100)]),
                Microop(MicroopKind.BR, [Operand.label(9)]),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(200)]),
                Microop(MicroopKind.LOAD_R, [r8, Operand.mem(rsp_reg, -8), Operand.imm(8)]),
                Microop(MicroopKind.ADD_R, [rax, r8]),
                Microop(MicroopKind.RET, []),
            ]
            fn = MicroopFn(name="bt_merge", microops=mops)
            crate = MicroopCrate(
                name="bt_merge_crate", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
            )
            interp = MicroopInterpreter()
            for a, b, mask in ((5, 5, 0), (5, 5, 1), (3, 10, 0), (10, 3, 1)):
                with self.subTest(cc=cc_name, a=a, b=b, mask=mask):
                    oracle = interp.run(crate, entry="bt_merge", args=[a, b, mask])
                    native = _run_materialized_native(crate, "bt_merge", [a, b, mask])
                    self.assertEqual(native, oracle)

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_gcc_elf64_and_pe32plus_bitops_native_parity(self) -> None:
        """End-to-end: GCC inline-asm BT/BTS/BTR/BTC (32+64-bit, imm+reg) compiled to
        BOTH Linux ELF64 and Windows PE32+ -> MOM lift -> native ELF64 -> host CPU parity."""
        c_src = r"""
#include <stdint.h>

uint64_t bitops_kernel(uint64_t x, uint64_t bit) {
    uint64_t v = x;
    uint8_t cf1 = 0, cf2 = 0;
    __asm__ volatile (
        "btq %2, %0\n\t"
        "setc %1\n\t"
        "btsq $7, %0\n\t"
        "btrq %2, %0\n\t"
        "btcq $15, %0\n\t"
        : "+r"(v), "=q"(cf1)
        : "r"(bit)
        : "cc"
    );
    uint32_t v32 = (uint32_t)v;
    __asm__ volatile (
        "btcl %2, %0\n\t"
        "setc %1\n\t"
        : "+r"(v32), "=q"(cf2)
        : "r"((uint32_t)bit)
        : "cc"
    );
    return (v & 0xFFFFFFFF00000000ULL) ^ (uint64_t)v32 ^ ((uint64_t)cf1 << 1) ^ (uint64_t)cf2;
}
"""
        elf_bytes = _compile_linux_elf_obj(c_src, "O2")
        _, elf_crate = lift_dropin_binary(elf_bytes, module_name="bitops_elf")
        all_kinds = {
            m.kind
            for mod in elf_crate.modules
            for fn in mod.functions
            for m in fn.microops
        }
        for req_k in (MicroopKind.BT_R, MicroopKind.BTS_R, MicroopKind.BTR_R, MicroopKind.BTC_R):
            self.assertIn(req_k, all_kinds)

        pe_bytes = _compile_win64_c_to_pe(c_src, "O2", pic=True)
        _, pe_crate = lift_dropin_binary(pe_bytes, module_name="bitops_pe")

        for x, bit in ((0, 0), (0x123456789ABCDEF0, 5), (0xFFFFFFFFFFFFFFFF, 63)):
            oracle = run_dropin_crate(elf_crate, "bitops_kernel", [x, bit])
            elf_native = _run_materialized_native(elf_crate, "bitops_kernel", [x, bit])
            pe_native = _run_materialized_native(pe_crate, "bitops_kernel", [x, bit])
            self.assertEqual(elf_native, oracle)
            self.assertEqual(pe_native, oracle)

    def test_bitops_fail_closed(self) -> None:
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rsp = Operand.reg(PhysReg(RegClass.GPR, 4))
        bad_cases = [
            ("width_0", [Microop(MicroopKind.BT_R, [rax, Operand.imm(1), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "unsupported BT_R width"),
            ("width_1", [Microop(MicroopKind.BTS_R, [rax, Operand.imm(1), Operand.imm(1)]), Microop(MicroopKind.RET, [])], "unsupported BTS_R width"),
            ("width_2", [Microop(MicroopKind.BTR_R, [rax, Operand.imm(1), Operand.imm(2)]), Microop(MicroopKind.RET, [])], "unsupported BTR_R width"),
            ("width_16", [Microop(MicroopKind.BTC_R, [rax, Operand.imm(1), Operand.imm(16)]), Microop(MicroopKind.RET, [])], "unsupported BTC_R width"),
            ("too_few", [Microop(MicroopKind.BT_R, [rax]), Microop(MicroopKind.RET, [])], "expects 2 or 3 operands"),
            ("too_many", [Microop(MicroopKind.BTS_R, [rax, Operand.imm(1), Operand.imm(8), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "expects 2 or 3 operands"),
            ("bad_width_tag", [Microop(MicroopKind.BTR_R, [rax, Operand.imm(1), rax]), Microop(MicroopKind.RET, [])], "width operand must be imm"),
            ("bad_bit_tag", [Microop(MicroopKind.BTC_R, [rax, Operand.label(0), Operand.imm(8)]), Microop(MicroopKind.RET, [])], "unsupported BTC_R bit operand"),
            (
                "rsp_live_flags",
                [
                    Microop(MicroopKind.CMP_R, [rax, Operand.imm(0), Operand.imm(64)]),
                    Microop(MicroopKind.BTS_R, [rsp, Operand.imm(0), Operand.imm(8)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(3), Operand.cond(CC_EQ)]),
                    Microop(MicroopKind.RET, []),
                ],
                "cannot preserve live non-CF flags across BTS_R mutating RSP",
            ),
        ]
        for name, mops, regex in bad_cases:
            with self.subTest(case=name):
                fn = MicroopFn(name=name, microops=mops)
                crate = MicroopCrate(
                    name="c", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, name)

    def test_mul_wide_and_imul_wide_32_and_64_bit_parity(self) -> None:
        """MUL_WIDE / IMUL_WIDE parity vs MicroopInterpreter for 32/64-bit, default
        1-op form, extended reg R12, virtual GPR16, src==RAX, 32-bit zero-extension
        of RAX/RDX, and carry flag output."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdx = Operand.reg(PhysReg(RegClass.GPR, 2))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r12 = Operand.reg(PhysReg(RegClass.GPR, 12))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))

        def _check(label: str, mops: list[Microop], args: list[int]) -> None:
            fn = MicroopFn(name="mw_fn", microops=mops)
            crate = MicroopCrate(
                name="mw_test", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
            )
            oracle = MicroopInterpreter().run(crate, entry="mw_fn", args=args)
            native = _run_materialized_native(crate, "mw_fn", args)
            self.assertEqual(native, oracle, f"{label}: native={hex(native & 0xFFFFFFFFFFFFFFFF)} oracle={hex(oracle & 0xFFFFFFFFFFFFFFFF)}")

        pairs = [
            (0, 0),
            (7, 9),
            (0xFFFFFFFF, 2),
            (0x7FFFFFFF, 2),
            (0x80000000, 0xFFFFFFFF),
            (0x1122334455667788, 0x99AABBCCDDEEFF01),
            (0xFFFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF),
            (0x8000000000000000, 0xFFFFFFFFFFFFFFFF),
        ]
        for kind in (MicroopKind.MUL_WIDE, MicroopKind.IMUL_WIDE):
            for width in (4, 8):
                for a, b in pairs:
                    with self.subTest(kind=kind.name, width=width, a=hex(a), b=hex(b)):
                        # Combine lo (RAX), hi (RDX), and CF into return value
                        _check(
                            f"{kind.name}_w{width}_r12",
                            [
                                Microop(MicroopKind.LOAD_IMM, [rdx, Operand.imm(0xAAAAAAAAAAAAAAAA)]),
                                Microop(MicroopKind.MOV_R, [rax, rdi]),
                                Microop(MicroopKind.MOV_R, [r12, rsi]),
                                Microop(kind, [r12, Operand.imm(width)]),
                                Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(CC_ULT)]),
                                Microop(MicroopKind.XOR_R, [rax, rdx]),
                                Microop(MicroopKind.RET, []),
                                Microop(MicroopKind.XOR_R, [rax, rdx]),
                                Microop(MicroopKind.XOR_R, [rax, Operand.imm(0x5555)]),
                                Microop(MicroopKind.RET, []),
                            ],
                            [a, b],
                        )
                        # Virtual GPR16 src
                        _check(
                            f"{kind.name}_w{width}_vreg",
                            [
                                Microop(MicroopKind.MOV_R, [rax, rdi]),
                                Microop(MicroopKind.MOV_R, [g16, rsi]),
                                Microop(kind, [g16, Operand.imm(width)]),
                                Microop(MicroopKind.ADD_R, [rax, rdx]),
                                Microop(MicroopKind.RET, []),
                            ],
                            [a, b],
                        )

        # Default 1-operand form (width=8) and src == RAX
        _check(
            "mul_wide_default_w8_self",
            [
                Microop(MicroopKind.MOV_R, [rax, rdi]),
                Microop(MicroopKind.MUL_WIDE, [rax]),
                Microop(MicroopKind.XOR_R, [rax, rdx]),
                Microop(MicroopKind.RET, []),
            ],
            [0x123456789ABCDEF0],
        )

    def test_mul_wide_cf_only_flag_merge_preserves_non_cf_flags_and_red_zone(self) -> None:
        """MUL_WIDE/IMUL_WIDE update ONLY CF in MicroopInterpreter; verify prior
        ZF/SF/OF from CMP_R and SysV red zone [RSP-8] survive while CF reflects overflow."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdx = Operand.reg(PhysReg(RegClass.GPR, 2))
        rcx = Operand.reg(PhysReg(RegClass.GPR, 1))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))
        rsp_reg = PhysReg(RegClass.GPR, 4)

        for cc_name, cc in (("ULT", CC_ULT), ("EQ", CC_EQ), ("NE", CC_NE), ("LT", CC_LT)):
            mops = [
                Microop(MicroopKind.LOAD_IMM, [r8, Operand.imm(0x2468ACE013579BDF)]),
                Microop(MicroopKind.STORE_R, [Operand.mem(rsp_reg, -8), r8, Operand.imm(8)]),
                Microop(MicroopKind.CMP_R, [rdi, rsi, Operand.imm(64)]),
                Microop(MicroopKind.MOV_R, [rax, rdx]),
                Microop(MicroopKind.MUL_WIDE, [rcx, Operand.imm(8)]),
                Microop(MicroopKind.BR_IF, [Operand.label(8), Operand.cond(cc)]),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(100)]),
                Microop(MicroopKind.BR, [Operand.label(9)]),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(200)]),
                Microop(MicroopKind.LOAD_R, [r8, Operand.mem(rsp_reg, -8), Operand.imm(8)]),
                Microop(MicroopKind.ADD_R, [rax, r8]),
                Microop(MicroopKind.RET, []),
            ]
            fn = MicroopFn(name="mw_merge", microops=mops)
            crate = MicroopCrate(
                name="mw_merge_crate", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
            )
            interp = MicroopInterpreter()
            for a, b, m1, m2 in (
                (5, 5, 3, 4),
                (5, 5, 0x100000000, 0x100000000),
                (3, 10, 3, 4),
                (10, 3, 0x100000000, 0x100000000),
            ):
                with self.subTest(cc=cc_name, a=a, b=b, m1=hex(m1)):
                    oracle = interp.run(crate, entry="mw_merge", args=[a, b, m1, m2])
                    native = _run_materialized_native(crate, "mw_merge", [a, b, m1, m2])
                    self.assertEqual(native, oracle)

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_gcc_elf64_and_pe32plus_mul_wide_int128_native_parity(self) -> None:
        """End-to-end: GCC -O2 128-bit unsigned+signed wide multiply compiled to BOTH
        Linux ELF64 and Windows PE32+ -> MOM lift -> native ELF64 -> host CPU parity."""
        c_src = r"""
#include <stdint.h>

uint64_t wide_mul_kernel(uint64_t a, uint64_t b) {
    unsigned __int128 u = (unsigned __int128)a * (unsigned __int128)b;
    __int128 s = (__int128)(int64_t)a * (__int128)(int64_t)b;
    uint64_t u_hi = (uint64_t)(u >> 64);
    uint64_t u_lo = (uint64_t)u;
    uint64_t s_hi = (uint64_t)((unsigned __int128)s >> 64);
    return (u_hi ^ s_hi) + u_lo;
}
"""
        elf_bytes = _compile_linux_elf_obj(c_src, "O2")
        _, elf_crate = lift_dropin_binary(elf_bytes, module_name="mw_elf")
        all_kinds = {
            m.kind
            for mod in elf_crate.modules
            for fn in mod.functions
            for m in fn.microops
        }
        self.assertIn(MicroopKind.MUL_WIDE, all_kinds)
        self.assertIn(MicroopKind.IMUL_WIDE, all_kinds)

        pe_bytes = _compile_win64_c_to_pe(c_src, "O2", pic=True)
        _, pe_crate = lift_dropin_binary(pe_bytes, module_name="mw_pe")

        for a, b in (
            (0, 0),
            (123456789, 987654321),
            (0x123456789ABCDEF0, 0xFEDCBA9876543210),
            (0xFFFFFFFFFFFFFFFF, 0x8000000000000001),
        ):
            oracle = run_dropin_crate(elf_crate, "wide_mul_kernel", [a, b])
            elf_native = _run_materialized_native(elf_crate, "wide_mul_kernel", [a, b])
            pe_native = _run_materialized_native(pe_crate, "wide_mul_kernel", [a, b])
            self.assertEqual(elf_native, oracle)
            self.assertEqual(pe_native, oracle)

    def test_mul_wide_fail_closed(self) -> None:
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        bad_cases = [
            ("width_0", [Microop(MicroopKind.MUL_WIDE, [rax, Operand.imm(0)]), Microop(MicroopKind.RET, [])], "unsupported MUL_WIDE width"),
            ("width_1", [Microop(MicroopKind.MUL_WIDE, [rax, Operand.imm(1)]), Microop(MicroopKind.RET, [])], "unsupported MUL_WIDE width"),
            ("width_2", [Microop(MicroopKind.IMUL_WIDE, [rax, Operand.imm(2)]), Microop(MicroopKind.RET, [])], "unsupported IMUL_WIDE width"),
            ("width_16", [Microop(MicroopKind.IMUL_WIDE, [rax, Operand.imm(16)]), Microop(MicroopKind.RET, [])], "unsupported IMUL_WIDE width"),
            ("too_few", [Microop(MicroopKind.MUL_WIDE, []), Microop(MicroopKind.RET, [])], "expects 1 or 2 operands"),
            ("too_many", [Microop(MicroopKind.IMUL_WIDE, [rax, Operand.imm(8), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "expects 1 or 2 operands"),
            ("bad_width_tag", [Microop(MicroopKind.MUL_WIDE, [rax, rax]), Microop(MicroopKind.RET, [])], "width operand must be imm"),
            ("bad_src_tag", [Microop(MicroopKind.IMUL_WIDE, [Operand.imm(1), Operand.imm(8)]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
        ]
        for name, mops, regex in bad_cases:
            with self.subTest(case=name):
                fn = MicroopFn(name=name, microops=mops)
                crate = MicroopCrate(
                    name="c", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, name)

    def test_string_movs_stos_lods_all_widths_and_modes_parity(self) -> None:
        """STRING_STOS, STRING_MOVS, STRING_LODS parity vs MicroopInterpreter across
        widths 1/2/4/8, modes 0 (single) and 1 (REP), including RCX==0 and LODS
        upper-bit preservation (w=1,2) vs zero-extension (w=4)."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rcx = Operand.reg(PhysReg(RegClass.GPR, 1))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))

        def _check(label: str, mops: list[Microop], data: bytes, args: list[int]) -> None:
            ds = DataSegment(data=data)
            fn = MicroopFn(name="str_fn", microops=mops)
            crate = MicroopCrate(
                name="str_test", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=ds)],
            )
            oracle = MicroopInterpreter().run(crate, entry="str_fn", args=args)
            native = _run_materialized_native(crate, "str_fn", args)
            self.assertEqual(native, oracle, f"{label}: native={hex(native & 0xFFFFFFFFFFFFFFFF)} oracle={hex(oracle & 0xFFFFFFFFFFFFFFFF)}")

        buf_init = bytes(range(128))
        for width in (1, 2, 4, 8):
            for mode, cnt in ((0, 1), (1, 4), (1, 0)):
                with self.subTest(width=width, mode=mode, cnt=cnt):
                    # STOS fill at GLOBAL_DATA_BASE + 0, MOVS copy to +64, LODS read from +64
                    _check(
                        f"stos_movs_lods_w{width}_m{mode}_c{cnt}",
                        [
                            Microop(MicroopKind.LOAD_IMM, [rdi, Operand.imm(GLOBAL_DATA_BASE)]),
                            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(0x1122334455667788)]),
                            Microop(MicroopKind.LOAD_IMM, [rcx, Operand.imm(cnt)]),
                            Microop(MicroopKind.STRING_STOS, [Operand.imm(width), Operand.imm(mode)]),
                            Microop(MicroopKind.LOAD_IMM, [rsi, Operand.imm(GLOBAL_DATA_BASE)]),
                            Microop(MicroopKind.LOAD_IMM, [rdi, Operand.imm(GLOBAL_DATA_BASE + 64)]),
                            Microop(MicroopKind.LOAD_IMM, [rcx, Operand.imm(cnt)]),
                            Microop(MicroopKind.STRING_MOVS, [Operand.imm(width), Operand.imm(mode)]),
                            # Seed RAX with sentinel before LODS to verify 8/16-bit preservation & 32-bit zero-ext
                            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(0xAABBCCDDEEFF0011)]),
                            Microop(MicroopKind.LOAD_IMM, [rsi, Operand.imm(GLOBAL_DATA_BASE + 64)]),
                            Microop(MicroopKind.LOAD_IMM, [rcx, Operand.imm(cnt)]),
                            Microop(MicroopKind.STRING_LODS, [Operand.imm(width), Operand.imm(mode)]),
                            Microop(MicroopKind.LOAD_R, [r8, Operand.mem(PhysReg(RegClass.GPR, 6), 0), Operand.imm(8)]),
                            Microop(MicroopKind.XOR_R, [rax, r8]),
                            Microop(MicroopKind.XOR_R, [rax, rcx]),
                            Microop(MicroopKind.RET, []),
                        ],
                        buf_init,
                        [],
                    )

    def test_string_cmps_scas_flags_and_zero_count_preservation_parity(self) -> None:
        """STRING_CMPS and STRING_SCAS parity across modes 0/1/2, widths 1/2/4/8,
        ZF/CF/SF outcomes, and RCX==0 preserving prior CMP_R flags."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rcx = Operand.reg(PhysReg(RegClass.GPR, 1))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))

        data = b"hello world\x00" + b"\x00" * 20 + b"hello wXrld\x00" + b"\x00" * 20
        # 1. REPE CMPSB: equal prefix vs mismatch at index 7, plus RCX==0 preserving prior CMP_R
        for cnt, prior_a, prior_b in ((5, 1, 2), (11, 5, 5), (0, 5, 5), (0, 1, 2)):
            with self.subTest(op="cmpsb", cnt=cnt, prior=(prior_a, prior_b)):
                mops = [
                    Microop(MicroopKind.LOAD_IMM, [r8, Operand.imm(prior_a)]),
                    Microop(MicroopKind.CMP_R, [r8, Operand.imm(prior_b), Operand.imm(64)]),
                    Microop(MicroopKind.LOAD_IMM, [rsi, Operand.imm(GLOBAL_DATA_BASE)]),
                    Microop(MicroopKind.LOAD_IMM, [rdi, Operand.imm(GLOBAL_DATA_BASE + 32)]),
                    Microop(MicroopKind.LOAD_IMM, [rcx, Operand.imm(cnt)]),
                    Microop(MicroopKind.STRING_CMPS, [Operand.imm(1), Operand.imm(1)]),
                    Microop(MicroopKind.MOV_R, [rax, rcx]),
                    Microop(MicroopKind.BR_IF, [Operand.label(9), Operand.cond(CC_EQ)]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.ADD_R, [rax, Operand.imm(1000)]),
                    Microop(MicroopKind.RET, []),
                ]
                crate = MicroopCrate(
                    name="cmps_test", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=data))],
                )
                self.assertEqual(
                    _run_materialized_native(crate, "f", []),
                    MicroopInterpreter().run(crate, entry="f", args=[]),
                )

        # 2. REPNE SCASB (strlen pattern) + RCX==0 preserving prior flags
        for target_byte, cnt in ((0, 32), (ord("w"), 32), (ord("Z"), 12), (0, 0)):
            with self.subTest(op="scasb", target=target_byte, cnt=cnt):
                mops = [
                    Microop(MicroopKind.LOAD_IMM, [r8, Operand.imm(3)]),
                    Microop(MicroopKind.CMP_R, [r8, Operand.imm(3), Operand.imm(64)]),
                    Microop(MicroopKind.LOAD_IMM, [rdi, Operand.imm(GLOBAL_DATA_BASE)]),
                    Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(target_byte)]),
                    Microop(MicroopKind.LOAD_IMM, [rcx, Operand.imm(cnt)]),
                    Microop(MicroopKind.STRING_SCAS, [Operand.imm(1), Operand.imm(2)]),
                    Microop(MicroopKind.MOV_R, [rax, rcx]),
                    Microop(MicroopKind.BR_IF, [Operand.label(9), Operand.cond(CC_EQ)]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.ADD_R, [rax, Operand.imm(2000)]),
                    Microop(MicroopKind.RET, []),
                ]
                crate = MicroopCrate(
                    name="scas_test", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=data))],
                )
                self.assertEqual(
                    _run_materialized_native(crate, "f", []),
                    MicroopInterpreter().run(crate, entry="f", args=[]),
                )

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_gcc_elf64_and_pe32plus_rep_string_ops_native_parity(self) -> None:
        """End-to-end: GCC inline-asm rep stosb + rep movsb + repe cmpsb + repne scasb
        compiled to BOTH Linux ELF64 and Windows PE32+ -> MOM -> native ELF64 -> host CPU."""
        c_src = r"""
#include <stdint.h>

uint64_t rep_string_kernel(uint64_t fill_byte, uint64_t mutate_idx) {
    uint8_t a[16];
    uint8_t b[16];
    uint8_t *pa = a;
    uint8_t *pb = b;
    uint64_t n = 16;
    __asm__ volatile (
        "rep stosb"
        : "+D"(pa), "+c"(n)
        : "a"((uint8_t)fill_byte)
        : "memory"
    );
    pa = a;
    pb = b;
    n = 16;
    __asm__ volatile (
        "rep movsb"
        : "+S"(pa), "+D"(pb), "+c"(n)
        :
        : "memory"
    );
    uint8_t target = (uint8_t)(fill_byte ^ 1);
    b[mutate_idx & 15] = target;
    pa = a;
    pb = b;
    n = 16;
    uint8_t eq = 0;
    __asm__ volatile (
        "repe cmpsb\n\t"
        "sete %3"
        : "+S"(pa), "+D"(pb), "+c"(n), "=q"(eq)
        :
        : "cc", "memory"
    );
    uint64_t rem_cmp = n;
    pb = b;
    n = 16;
    __asm__ volatile (
        "repne scasb"
        : "+D"(pb), "+c"(n)
        : "a"(target)
        : "cc", "memory"
    );
    return (rem_cmp << 16) | (n << 8) | (uint64_t)eq;
}
"""
        elf_bytes = _compile_linux_elf_obj(c_src, "O2")
        _, elf_crate = lift_dropin_binary(elf_bytes, module_name="str_elf")
        all_kinds = {
            m.kind
            for mod in elf_crate.modules
            for fn in mod.functions
            for m in fn.microops
        }
        for req_k in (
            MicroopKind.STRING_STOS,
            MicroopKind.STRING_MOVS,
            MicroopKind.STRING_CMPS,
            MicroopKind.STRING_SCAS,
        ):
            self.assertIn(req_k, all_kinds)

        pe_bytes = _compile_win64_c_to_pe(c_src, "O2", pic=True)
        _, pe_crate = lift_dropin_binary(pe_bytes, module_name="str_pe")

        for fill_byte, mutate_idx in ((0x41, 0), (0x5A, 7), (0xFF, 15)):
            oracle = run_dropin_crate(elf_crate, "rep_string_kernel", [fill_byte, mutate_idx])
            elf_native = _run_materialized_native(elf_crate, "rep_string_kernel", [fill_byte, mutate_idx])
            pe_native = _run_materialized_native(pe_crate, "rep_string_kernel", [fill_byte, mutate_idx])
            self.assertEqual(elf_native, oracle)
            self.assertEqual(pe_native, oracle)

    def test_string_ops_fail_closed(self) -> None:
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        bad_cases = [
            ("width_3", [Microop(MicroopKind.STRING_MOVS, [Operand.imm(3), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "unsupported STRING_MOVS width"),
            ("width_16", [Microop(MicroopKind.STRING_STOS, [Operand.imm(16), Operand.imm(1)]), Microop(MicroopKind.RET, [])], "unsupported STRING_STOS width"),
            ("movs_mode_2", [Microop(MicroopKind.STRING_MOVS, [Operand.imm(1), Operand.imm(2)]), Microop(MicroopKind.RET, [])], "unsupported STRING_MOVS mode"),
            ("stos_mode_2", [Microop(MicroopKind.STRING_STOS, [Operand.imm(1), Operand.imm(2)]), Microop(MicroopKind.RET, [])], "unsupported STRING_STOS mode"),
            ("lods_mode_2", [Microop(MicroopKind.STRING_LODS, [Operand.imm(1), Operand.imm(2)]), Microop(MicroopKind.RET, [])], "unsupported STRING_LODS mode"),
            ("cmps_mode_3", [Microop(MicroopKind.STRING_CMPS, [Operand.imm(1), Operand.imm(3)]), Microop(MicroopKind.RET, [])], "unsupported STRING_CMPS mode"),
            ("too_many_ops", [Microop(MicroopKind.STRING_SCAS, [Operand.imm(1), Operand.imm(1), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "expects at most 2 operands"),
            ("bad_width_tag", [Microop(MicroopKind.STRING_MOVS, [rax, Operand.imm(0)]), Microop(MicroopKind.RET, [])], "width operand must be imm"),
            ("bad_mode_tag", [Microop(MicroopKind.STRING_SCAS, [Operand.imm(1), rax]), Microop(MicroopKind.RET, [])], "mode operand must be imm"),
        ]
        for name, mops, regex in bad_cases:
            with self.subTest(case=name):
                fn = MicroopFn(name=name, microops=mops)
                crate = MicroopCrate(
                    name="c", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, name)

    def test_div_and_udiv_two_limb_and_two_op_parity(self) -> None:
        """DIV_R / UDIV_R parity vs MicroopInterpreter for 32/64-bit two-limb hardware
        forms and 2-operand 64-bit forms, including negative values, non-zero high limb,
        extended reg R12, virtual GPR16, and divisor==RAX/RDX."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdx = Operand.reg(PhysReg(RegClass.GPR, 2))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r12 = Operand.reg(PhysReg(RegClass.GPR, 12))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))

        def _check(label: str, mops: list[Microop], args: list[int]) -> None:
            fn = MicroopFn(name="div_fn", microops=mops)
            crate = MicroopCrate(
                name="div_test", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
            )
            oracle = MicroopInterpreter().run(crate, entry="div_fn", args=args)
            native = _run_materialized_native(crate, "div_fn", args)
            self.assertEqual(native, oracle, f"{label}: native={hex(native & 0xFFFFFFFFFFFFFFFF)} oracle={hex(oracle & 0xFFFFFFFFFFFFFFFF)}")

        # 1. Signed two-limb DIV_R (32-bit and 64-bit)
        for width, hi, lo, dv in (
            (32, 0, 100, 7),
            (32, 0xFFFFFFFF, (-100) & 0xFFFFFFFF, 7),
            (32, 0, 100, (-7) & 0xFFFFFFFF),
            (32, 0xFFFFFFFF, (-100) & 0xFFFFFFFF, (-7) & 0xFFFFFFFF),
            (64, 0, 1000000000000, 97),
            (64, -1, -1000000000000, 97),
            (64, 0, 1000000000000, -97),
            (64, -1, -1000000000000, -97),
            (64, 5, 0x123456789ABCDEF0, 1000003),
        ):
            with self.subTest(op="DIV_R", width=width, lo=lo, dv=dv):
                _check(
                    f"div_w{width}_r12",
                    [
                        Microop(MicroopKind.MOV_R, [rax, rdi]),
                        Microop(MicroopKind.MOV_R, [rdx, rsi]),
                        Microop(MicroopKind.LOAD_IMM, [r12, Operand.imm(dv)]),
                        Microop(MicroopKind.DIV_R, [rax, r12, rdx, Operand.imm(width)]),
                        Microop(MicroopKind.SHL_R, [rdx, Operand.imm(1)]),
                        Microop(MicroopKind.XOR_R, [rax, rdx]),
                        Microop(MicroopKind.RET, []),
                    ],
                    [lo, hi],
                )
                # Virtual GPR16 divisor
                _check(
                    f"div_w{width}_vreg",
                    [
                        Microop(MicroopKind.MOV_R, [rax, rdi]),
                        Microop(MicroopKind.MOV_R, [rdx, rsi]),
                        Microop(MicroopKind.LOAD_IMM, [g16, Operand.imm(dv)]),
                        Microop(MicroopKind.DIV_R, [rax, g16, rdx, Operand.imm(width)]),
                        Microop(MicroopKind.XOR_R, [rax, rdx]),
                        Microop(MicroopKind.RET, []),
                    ],
                    [lo, hi],
                )

        # 2. Unsigned two-limb UDIV_R (32-bit and 64-bit, including non-zero high limb)
        for width, hi, lo, dv in (
            (32, 0, 0xFFFFFFFF, 13),
            (32, 3, 0x12345678, 17),
            (64, 0, 0xFFFFFFFFFFFFFFFF, 13),
            (64, 7, 0xDEADBEEFCAFEBABE, 1000000007),
        ):
            with self.subTest(op="UDIV_R", width=width, hi=hi, dv=dv):
                _check(
                    f"udiv_w{width}_r12",
                    [
                        Microop(MicroopKind.MOV_R, [rax, rdi]),
                        Microop(MicroopKind.MOV_R, [rdx, rsi]),
                        Microop(MicroopKind.LOAD_IMM, [r12, Operand.imm(dv)]),
                        Microop(MicroopKind.UDIV_R, [rax, r12, rdx, Operand.imm(width)]),
                        Microop(MicroopKind.XOR_R, [rax, rdx]),
                        Microop(MicroopKind.RET, []),
                    ],
                    [lo, hi],
                )

        # 3. 2-operand 64-bit form including divisor==RAX, divisor==RDX, and virtual GPRs
        for kind in (MicroopKind.DIV_R, MicroopKind.UDIV_R):
            _check(
                f"{kind.name}_2op_div_rax",
                [
                    Microop(MicroopKind.MOV_R, [rax, rsi]),
                    Microop(kind, [rdi, rax]),
                    Microop(MicroopKind.XOR_R, [rax, rdx]),
                    Microop(MicroopKind.RET, []),
                ],
                [123456789, 97],
            )
            _check(
                f"{kind.name}_2op_vreg",
                [
                    Microop(MicroopKind.MOV_R, [g16, rdi]),
                    Microop(MicroopKind.MOV_R, [g17, rsi]),
                    Microop(kind, [g16, g17]),
                    Microop(MicroopKind.XOR_R, [rax, rdx]),
                    Microop(MicroopKind.RET, []),
                ],
                [-987654321 if kind is MicroopKind.DIV_R else 987654321, 131],
            )

    def test_div_preserves_live_flags_and_red_zone(self) -> None:
        """DIV_R/UDIV_R leave hardware flags undefined while MicroopInterpreter preserves
        flags. Verify prior CMP_R flags and SysV red zone [RSP-8] survive division."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdx = Operand.reg(PhysReg(RegClass.GPR, 2))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))
        r9 = Operand.reg(PhysReg(RegClass.GPR, 9))
        rsp_reg = PhysReg(RegClass.GPR, 4)

        mops = [
            Microop(MicroopKind.LOAD_IMM, [r8, Operand.imm(0x55AA55AA11223344)]),
            Microop(MicroopKind.STORE_R, [Operand.mem(rsp_reg, -8), r8, Operand.imm(8)]),
            Microop(MicroopKind.CMP_R, [rdi, rsi, Operand.imm(64)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(1000)]),
            Microop(MicroopKind.LOAD_IMM, [rdx, Operand.imm(0)]),
            Microop(MicroopKind.LOAD_IMM, [r9, Operand.imm(13)]),
            Microop(MicroopKind.UDIV_R, [rax, r9, rdx, Operand.imm(64)]),
            Microop(MicroopKind.BR_IF, [Operand.label(10), Operand.cond(CC_ULT)]),
            Microop(MicroopKind.ADD_R, [rax, Operand.imm(100)]),
            Microop(MicroopKind.BR, [Operand.label(11)]),
            Microop(MicroopKind.ADD_R, [rax, Operand.imm(200)]),
            Microop(MicroopKind.LOAD_R, [r8, Operand.mem(rsp_reg, -8), Operand.imm(8)]),
            Microop(MicroopKind.ADD_R, [rax, r8]),
            Microop(MicroopKind.RET, []),
        ]
        crate = MicroopCrate(
            name="div_flags", target=Target.X86_64Linux,
            modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=b""))],
        )
        interp = MicroopInterpreter()
        for a, b in ((3, 10), (10, 3), (7, 7)):
            self.assertEqual(
                _run_materialized_native(crate, "f", [a, b]),
                interp.run(crate, entry="f", args=[a, b]),
            )

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_gcc_elf64_and_pe32plus_div_mod_native_parity(self) -> None:
        """End-to-end: GCC -O2 signed+unsigned 32/64-bit division & modulo compiled to
        BOTH Linux ELF64 and Windows PE32+ -> MOM -> native ELF64 -> host CPU parity."""
        c_src = r"""
#include <stdint.h>

int64_t div_mod_kernel(int64_t a, int64_t b, uint64_t ua, uint64_t ub) {
    int64_t sq = a / b;
    int64_t sr = a % b;
    uint64_t uq = ua / ub;
    uint64_t ur = ua % ub;
    int32_t sq32 = (int32_t)a / (int32_t)b;
    uint32_t ur32 = (uint32_t)ua % (uint32_t)ub;
    return (sq ^ sr) + (int64_t)(uq ^ ur) + (int64_t)sq32 + (int64_t)ur32;
}
"""
        elf_bytes = _compile_linux_elf_obj(c_src, "O2")
        _, elf_crate = lift_dropin_binary(elf_bytes, module_name="div_elf")
        all_kinds = {
            m.kind
            for mod in elf_crate.modules
            for fn in mod.functions
            for m in fn.microops
        }
        self.assertIn(MicroopKind.DIV_R, all_kinds)
        self.assertIn(MicroopKind.UDIV_R, all_kinds)

        pe_bytes = _compile_win64_c_to_pe(c_src, "O2", pic=True)
        _, pe_crate = lift_dropin_binary(pe_bytes, module_name="div_pe")

        for args in (
            [1000, 7, 1000, 7],
            [-123456789, 97, 0xFEDCBA9876543210, 1000003],
            [987654321, -131, 0x00000001FFFFFFFF, 37],
            [-987654321, -131, 42, 42],
        ):
            oracle = run_dropin_crate(elf_crate, "div_mod_kernel", args)
            elf_native = _run_materialized_native(elf_crate, "div_mod_kernel", args)
            pe_native = _run_materialized_native(pe_crate, "div_mod_kernel", args)
            self.assertEqual(elf_native, oracle)
            self.assertEqual(pe_native, oracle)

    def test_div_fail_closed(self) -> None:
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rcx = Operand.reg(PhysReg(RegClass.GPR, 1))
        rdx = Operand.reg(PhysReg(RegClass.GPR, 2))
        bad_cases = [
            ("too_few", [Microop(MicroopKind.DIV_R, [rax]), Microop(MicroopKind.RET, [])], "expects 2 to 4 operands"),
            ("too_many", [Microop(MicroopKind.UDIV_R, [rax, rcx, rdx, Operand.imm(64), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "expects 2 to 4 operands"),
            ("bad_dst", [Microop(MicroopKind.DIV_R, [rcx, rax, rdx, Operand.imm(64)]), Microop(MicroopKind.RET, [])], "requires dst=RAX and hi=RDX"),
            ("bad_hi", [Microop(MicroopKind.UDIV_R, [rax, rcx, rcx, Operand.imm(64)]), Microop(MicroopKind.RET, [])], "requires dst=RAX and hi=RDX"),
            ("width_16", [Microop(MicroopKind.DIV_R, [rax, rcx, rdx, Operand.imm(16)]), Microop(MicroopKind.RET, [])], "unsupported DIV_R width"),
            ("width_8", [Microop(MicroopKind.UDIV_R, [rax, rcx, rdx, Operand.imm(8)]), Microop(MicroopKind.RET, [])], "unsupported UDIV_R width"),
            ("bad_width_tag", [Microop(MicroopKind.DIV_R, [rax, rcx, rdx, rcx]), Microop(MicroopKind.RET, [])], "width operand must be imm"),
            ("bad_div_tag", [Microop(MicroopKind.UDIV_R, [rax, Operand.imm(3)]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
        ]
        for name, mops, regex in bad_cases:
            with self.subTest(case=name):
                fn = MicroopFn(name=name, microops=mops)
                crate = MicroopCrate(
                    name="c", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, name)

    def test_div_zero_and_signed_overflow_trap_with_sigfpe(self) -> None:
        """Division by zero and signed INT64_MIN/-1 (#DE) raise MicroopRuntimeError in
        the oracle and trap natively with SIGFPE (-8) rather than silently succeeding."""
        from ubeloer_primitives.self_compiler.mom.interpreter import MicroopRuntimeError
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rcx = Operand.reg(PhysReg(RegClass.GPR, 1))
        rdx = Operand.reg(PhysReg(RegClass.GPR, 2))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))

        for label, mops, args in (
            (
                "udiv_zero",
                [
                    Microop(MicroopKind.MOV_R, [rax, rdi]),
                    Microop(MicroopKind.LOAD_IMM, [rdx, Operand.imm(0)]),
                    Microop(MicroopKind.MOV_R, [rcx, rsi]),
                    Microop(MicroopKind.UDIV_R, [rax, rcx, rdx, Operand.imm(64)]),
                    Microop(MicroopKind.RET, []),
                ],
                [42, 0],
            ),
            (
                "idiv_int64_min_overflow",
                [
                    Microop(MicroopKind.MOV_R, [rax, rdi]),
                    Microop(MicroopKind.LOAD_IMM, [rdx, Operand.imm(-1)]),
                    Microop(MicroopKind.MOV_R, [rcx, rsi]),
                    Microop(MicroopKind.DIV_R, [rax, rcx, rdx, Operand.imm(64)]),
                    Microop(MicroopKind.RET, []),
                ],
                [-1 << 63, -1],
            ),
        ):
            with self.subTest(case=label):
                crate = MicroopCrate(
                    name=label, target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaises(MicroopRuntimeError):
                    MicroopInterpreter().run(crate, entry="f", args=args)
                elf_bytes = materialize_crate_to_elf64(crate, "f", args)
                with tempfile.TemporaryDirectory(prefix="mom-div-de-") as td:
                    bin_path = Path(td) / "trap_bin"
                    bin_path.write_bytes(elf_bytes)
                    bin_path.chmod(0o755)
                    validate_linux_elf(bin_path)
                    proc = subprocess.run([str(bin_path)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, -8, f"{label}: expected SIGFPE (-8), got {proc.returncode}")

    def test_shld_and_shrd_32_and_64_bit_imm_and_cl_parity(self) -> None:
        """SHLD_R / SHRD_R parity vs MicroopInterpreter for 32/64-bit, imm8 & CL counts
        (including 0, 1, 31, 32, 63, 64), extended regs R12/R13, virtual GPR16/GPR17,
        and default 3-operand form."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rcx = Operand.reg(PhysReg(RegClass.GPR, 1))
        rdx = Operand.reg(PhysReg(RegClass.GPR, 2))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r12 = Operand.reg(PhysReg(RegClass.GPR, 12))
        r13 = Operand.reg(PhysReg(RegClass.GPR, 13))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))
        a = 0xDEADBEEF12345678
        b = 0xCAFEBABE9ABCDEF0

        def _check(label: str, mops: list[Microop], args: list[int]) -> None:
            fn = MicroopFn(name="shd_fn", microops=mops)
            crate = MicroopCrate(
                name="shd_test", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
            )
            oracle = MicroopInterpreter().run(crate, entry="shd_fn", args=args)
            native = _run_materialized_native(crate, "shd_fn", args)
            self.assertEqual(native, oracle, f"{label}: native={hex(native & 0xFFFFFFFFFFFFFFFF)} oracle={hex(oracle & 0xFFFFFFFFFFFFFFFF)}")

        for kind in (MicroopKind.SHLD_R, MicroopKind.SHRD_R):
            for width in (4, 8):
                for cnt in (0, 1, 7, 31, 32, 63, 64):
                    with self.subTest(kind=kind.name, width=width, imm=cnt):
                        _check(
                            f"{kind.name}_w{width}_imm{cnt}",
                            [
                                Microop(MicroopKind.MOV_R, [r12, rdi]),
                                Microop(MicroopKind.MOV_R, [r13, rsi]),
                                Microop(kind, [r12, r13, Operand.imm(cnt), Operand.imm(width)]),
                                Microop(MicroopKind.MOV_R, [rax, r12]),
                                Microop(MicroopKind.BR_IF, [Operand.label(6), Operand.cond(CC_ULT)]),
                                Microop(MicroopKind.RET, []),
                                Microop(MicroopKind.XOR_R, [rax, Operand.imm(0x5555)]),
                                Microop(MicroopKind.RET, []),
                            ],
                            [a, b],
                        )
                        _check(
                            f"{kind.name}_w{width}_cl_{cnt}_vreg",
                            [
                                Microop(MicroopKind.MOV_R, [g16, rdi]),
                                Microop(MicroopKind.MOV_R, [g17, rsi]),
                                Microop(MicroopKind.MOV_R, [rcx, rdx]),
                                Microop(kind, [g16, g17, rcx, Operand.imm(width)]),
                                Microop(MicroopKind.MOV_R, [rax, g16]),
                                Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(CC_ULT)]),
                                Microop(MicroopKind.RET, []),
                                Microop(MicroopKind.XOR_R, [rax, Operand.imm(0x3333)]),
                                Microop(MicroopKind.RET, []),
                            ],
                            [a, b, cnt],
                        )

        # Default 3-operand form (width=8)
        _check(
            "shld_default_w8",
            [
                Microop(MicroopKind.MOV_R, [rax, rdi]),
                Microop(MicroopKind.SHLD_R, [rax, rsi, Operand.imm(12)]),
                Microop(MicroopKind.RET, []),
            ],
            [a, b],
        )

    def test_shld_shrd_zero_count_preserves_prior_flags_and_count1_of_parity(self) -> None:
        """Verify SHLD_R/SHRD_R with count==0 preserves prior CMP_R flags and count==1
        matches ZF/CF/SF/OF (CC_EQ, CC_ULT, CC_LT) against MicroopInterpreter."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rcx = Operand.reg(PhysReg(RegClass.GPR, 1))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))

        # 1. count==0 via CL preserves prior CMP_R flags
        for prior_a, prior_b in ((5, 5), (3, 10), (10, 3)):
            mops = [
                Microop(MicroopKind.LOAD_IMM, [r8, Operand.imm(prior_a)]),
                Microop(MicroopKind.CMP_R, [r8, Operand.imm(prior_b), Operand.imm(64)]),
                Microop(MicroopKind.LOAD_IMM, [rcx, Operand.imm(0)]),
                Microop(MicroopKind.MOV_R, [rax, rdi]),
                Microop(MicroopKind.SHLD_R, [rax, rsi, rcx, Operand.imm(8)]),
                Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(CC_LT)]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.ADD_R, [rax, Operand.imm(1000)]),
                Microop(MicroopKind.RET, []),
            ]
            crate = MicroopCrate(
                name="shld_zero_flags", target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=b""))],
            )
            self.assertEqual(
                _run_materialized_native(crate, "f", [0x1234, 0x5678]),
                MicroopInterpreter().run(crate, entry="f", args=[0x1234, 0x5678]),
            )

        # 2. count==1 signed/OF parity (sign change vs no sign change)
        for kind in (MicroopKind.SHLD_R, MicroopKind.SHRD_R):
            for x, y in ((0x4000000000000000, 1), (0x8000000000000000, 0), (0, 0)):
                mops = [
                    Microop(MicroopKind.MOV_R, [rax, rdi]),
                    Microop(kind, [rax, rsi, Operand.imm(1), Operand.imm(8)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(4), Operand.cond(CC_LT)]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.XOR_R, [rax, Operand.imm(0x7777)]),
                    Microop(MicroopKind.RET, []),
                ]
                crate = MicroopCrate(
                    name="shd_of1", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=b""))],
                )
                self.assertEqual(
                    _run_materialized_native(crate, "f", [x, y]),
                    MicroopInterpreter().run(crate, entry="f", args=[x, y]),
                )

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_gcc_elf64_and_pe32plus_shld_shrd_int128_native_parity(self) -> None:
        """End-to-end: GCC -O2 128-bit shifts (SHLD/SHRD) compiled to BOTH Linux ELF64
        and Windows PE32+ -> MOM -> native ELF64 -> host CPU parity."""
        c_src = r"""
#include <stdint.h>

uint64_t shift128_kernel(uint64_t hi, uint64_t lo, uint64_t k) {
    unsigned __int128 v = ((unsigned __int128)hi << 64) | (unsigned __int128)lo;
    unsigned __int128 l1 = v << 13;
    unsigned __int128 r1 = l1 >> 7;
    unsigned __int128 l2 = r1 << (k & 31);
    unsigned __int128 r2 = l2 >> ((k + 5) & 31);
    return (uint64_t)(r2 >> 64) ^ (uint64_t)r2;
}
"""
        elf_bytes = _compile_linux_elf_obj(c_src, "O2")
        _, elf_crate = lift_dropin_binary(elf_bytes, module_name="shd_elf")
        all_kinds = {
            m.kind
            for mod in elf_crate.modules
            for fn in mod.functions
            for m in fn.microops
        }
        self.assertIn(MicroopKind.SHLD_R, all_kinds)
        self.assertIn(MicroopKind.SHRD_R, all_kinds)

        pe_bytes = _compile_win64_c_to_pe(c_src, "O2", pic=True)
        _, pe_crate = lift_dropin_binary(pe_bytes, module_name="shd_pe")

        for args in (
            [0, 0, 0],
            [0x123456789ABCDEF0, 0xFEDCBA9876543210, 0],
            [0x123456789ABCDEF0, 0xFEDCBA9876543210, 17],
            [0xFFFFFFFFFFFFFFFF, 0x8000000000000001, 31],
        ):
            oracle = run_dropin_crate(elf_crate, "shift128_kernel", args)
            elf_native = _run_materialized_native(elf_crate, "shift128_kernel", args)
            pe_native = _run_materialized_native(pe_crate, "shift128_kernel", args)
            self.assertEqual(elf_native, oracle)
            self.assertEqual(pe_native, oracle)

    def test_shld_shrd_fail_closed(self) -> None:
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        bad_cases = [
            ("too_few", [Microop(MicroopKind.SHLD_R, [rax, rsi]), Microop(MicroopKind.RET, [])], "expects 3 or 4 operands"),
            ("too_many", [Microop(MicroopKind.SHRD_R, [rax, rsi, Operand.imm(1), Operand.imm(8), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "expects 3 or 4 operands"),
            ("width_2", [Microop(MicroopKind.SHLD_R, [rax, rsi, Operand.imm(1), Operand.imm(2)]), Microop(MicroopKind.RET, [])], "unsupported SHLD_R width"),
            ("width_16", [Microop(MicroopKind.SHRD_R, [rax, rsi, Operand.imm(1), Operand.imm(16)]), Microop(MicroopKind.RET, [])], "unsupported SHRD_R width"),
            ("non_rcx_cnt", [Microop(MicroopKind.SHLD_R, [rax, rsi, rsi, Operand.imm(8)]), Microop(MicroopKind.RET, [])], "register count must be RCX/CL"),
            ("bad_width_tag", [Microop(MicroopKind.SHRD_R, [rax, rsi, Operand.imm(1), rax]), Microop(MicroopKind.RET, [])], "width operand must be imm"),
            ("bad_cnt_tag", [Microop(MicroopKind.SHLD_R, [rax, rsi, Operand.label(0), Operand.imm(8)]), Microop(MicroopKind.RET, [])], "unsupported SHLD_R count operand"),
        ]
        for name, mops, regex in bad_cases:
            with self.subTest(case=name):
                fn = MicroopFn(name=name, microops=mops)
                crate = MicroopCrate(
                    name="c", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, name)

    def test_subword_cmp_and_test_reg_imm_native_parity(self) -> None:
        """8-bit and 16-bit CMP_R and TEST_R (reg+imm, SIL/DIL REX-safe, R12/R13,
        virtual GPR16/GPR17, upper-bit masking, signed/unsigned immediates)."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r12 = Operand.reg(PhysReg(RegClass.GPR, 12))
        r13 = Operand.reg(PhysReg(RegClass.GPR, 13))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))
        interp = MicroopInterpreter()

        def _check_cc(name: str, pre_mops: list[Microop], cmp_mop: Microop, args: list[int]) -> None:
            for cc in (CC_EQ, CC_NE, CC_LT, CC_ULT):
                k = len(pre_mops)
                mops = [
                    *pre_mops,
                    cmp_mop,
                    Microop(MicroopKind.BR_IF, [Operand.label(k + 4), Operand.cond(cc)]),
                    Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(0)]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(1)]),
                    Microop(MicroopKind.RET, []),
                ]
                crate = MicroopCrate(
                    name=name,
                    target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=b""))],
                )
                expected = interp.run(crate, entry="f", args=args)
                actual = _run_materialized_native(crate, "f", args)
                self.assertEqual(actual, expected, f"{name} cc={cc} args={args}")

        # 1. 8-bit CMP_R and TEST_R reg-reg across SIL/DIL (regs 6/7 -> requires REX to avoid DH/BH/AH/CH),
        #    R12/R13 (high regs), and virtual GPR16/GPR17. Upper bytes intentionally differ (e.g. 0xAA00 vs 0x5500).
        pairs_8 = (
            (0x112233445566AA00, 0x9988776655445500),
            (0x000000000000FF7F, 0x0000000000000080),
            (0xDEADBEEFCAFE0080, 0x123456789ABCFF7F),
            (0x01020304050607FF, 0xF0E0D0C0B0A09001),
            (0x0000000000000180, 0x0000000000000280),
        )
        for a, b in pairs_8:
            for kind in (MicroopKind.CMP_R, MicroopKind.TEST_R):
                _check_cc(f"{kind.name}_w8_dil_sil", [], Microop(kind, [rdi, rsi, Operand.imm(8)]), [a, b])
                _check_cc(
                    f"{kind.name}_w8_r12_r13",
                    [Microop(MicroopKind.MOV_R, [r12, rdi]), Microop(MicroopKind.MOV_R, [r13, rsi])],
                    Microop(kind, [r12, r13, Operand.imm(8)]),
                    [a, b],
                )
                _check_cc(
                    f"{kind.name}_w8_vreg",
                    [Microop(MicroopKind.MOV_R, [g16, rdi]), Microop(MicroopKind.MOV_R, [g17, rsi])],
                    Microop(kind, [g16, g17, Operand.imm(8)]),
                    [a, b],
                )

        # 2. 8-bit CMP_R and TEST_R reg-imm (signed negative & unsigned high-bit immediates)
        for a, imm in (
            (0x123456789ABCFF80, 0x80),
            (0x123456789ABCFF80, -128),
            (0x123456789ABC00FF, -1),
            (0x123456789ABC00FF, 0xFF),
            (0x123456789ABCFF7F, 0x80),
            (0x123456789ABCFF00, 0),
        ):
            for kind in (MicroopKind.CMP_R, MicroopKind.TEST_R):
                _check_cc(f"{kind.name}_w8_imm_dil", [], Microop(kind, [rdi, Operand.imm(imm), Operand.imm(8)]), [a])
                _check_cc(
                    f"{kind.name}_w8_imm_vreg",
                    [Microop(MicroopKind.MOV_R, [g16, rdi])],
                    Microop(kind, [g16, Operand.imm(imm), Operand.imm(8)]),
                    [a],
                )

        # 3. 16-bit CMP_R and TEST_R reg-reg and reg-imm
        pairs_16 = (
            (0xFFFF000012340000, 0x0000FFFF56780000),
            (0xDEADBEEF00007FFF, 0x1234567800008000),
            (0x1111222233338000, 0x4444555566667FFF),
            (0xAAAABBBBCCCCFFFF, 0x1111222233330001),
        )
        for a, b in pairs_16:
            for kind in (MicroopKind.CMP_R, MicroopKind.TEST_R):
                _check_cc(f"{kind.name}_w16_di_si", [], Microop(kind, [rdi, rsi, Operand.imm(16)]), [a, b])
                _check_cc(
                    f"{kind.name}_w16_r12_r13",
                    [Microop(MicroopKind.MOV_R, [r12, rdi]), Microop(MicroopKind.MOV_R, [r13, rsi])],
                    Microop(kind, [r12, r13, Operand.imm(16)]),
                    [a, b],
                )
                _check_cc(
                    f"{kind.name}_w16_vreg",
                    [Microop(MicroopKind.MOV_R, [g16, rdi]), Microop(MicroopKind.MOV_R, [g17, rsi])],
                    Microop(kind, [g16, g17, Operand.imm(16)]),
                    [a, b],
                )

        for a, imm in (
            (0xDEADBEEF00008000, 0x8000),
            (0xDEADBEEF00008000, -32768),
            (0xDEADBEEF0000FFFF, -1),
            (0xDEADBEEF0000FFFF, 0xFFFF),
            (0xDEADBEEF00007FFF, 0x8000),
            (0xDEADBEEF00000000, 0),
        ):
            for kind in (MicroopKind.CMP_R, MicroopKind.TEST_R):
                _check_cc(f"{kind.name}_w16_imm_di", [], Microop(kind, [rdi, Operand.imm(imm), Operand.imm(16)]), [a])
                _check_cc(
                    f"{kind.name}_w16_imm_vreg",
                    [Microop(MicroopKind.MOV_R, [g16, rdi])],
                    Microop(kind, [g16, Operand.imm(imm), Operand.imm(16)]),
                    [a],
                )

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_gcc_elf64_and_pe32plus_subword_cmp_test_native_parity(self) -> None:
        """End-to-end: GCC -O2 byte/word comparison and bit-test classifier compiled to
        BOTH Linux ELF64 and Windows PE32+ -> MOM -> native ELF64 -> host CPU parity."""
        c_src = r"""
#include <stdint.h>

int64_t subword_classify(uint64_t raw_a, uint64_t raw_b) {
    uint8_t a8 = (uint8_t)raw_a;
    uint8_t b8 = (uint8_t)raw_b;
    int8_t sa8 = (int8_t)raw_a;
    int8_t sb8 = (int8_t)raw_b;
    uint16_t a16 = (uint16_t)raw_a;
    uint16_t b16 = (uint16_t)raw_b;
    int16_t sa16 = (int16_t)raw_a;
    int16_t sb16 = (int16_t)raw_b;

    int64_t score = 0;
    if (a8 == b8) score += 1;
    if (a8 < b8) score += 2;
    if (sa8 < sb8) score += 4;
    if (a8 == 0x80u) score += 8;
    if ((a8 & 0x81u) != 0) score += 16;
    if ((a8 & b8) == 0) score += 32;

    if (a16 == b16) score += 64;
    if (a16 < b16) score += 128;
    if (sa16 < sb16) score += 256;
    if (a16 == 0x8001u) score += 512;
    if ((a16 & 0x8001u) != 0) score += 1024;
    if ((a16 & b16) == 0) score += 2048;
    return score;
}
"""
        elf_bytes = _compile_linux_elf_obj(c_src, "O2")
        _, elf_crate = lift_dropin_binary(elf_bytes, module_name="subword_elf")
        subword_ops = {
            (m.kind, int(m.operands[2].value))
            for mod in elf_crate.modules
            for fn in mod.functions
            for m in fn.microops
            if m.kind in (MicroopKind.CMP_R, MicroopKind.TEST_R)
            and len(m.operands) >= 3
            and m.operands[2].tag == "imm"
            and int(m.operands[2].value) in (8, 16)
        }
        self.assertTrue(
            any(k is MicroopKind.CMP_R and w in (8, 16) for k, w in subword_ops),
            f"expected 8/16-bit CMP_R in lifted GCC code, got {subword_ops}",
        )
        self.assertTrue(
            any(k is MicroopKind.TEST_R and w in (8, 16) for k, w in subword_ops),
            f"expected 8/16-bit TEST_R in lifted GCC code, got {subword_ops}",
        )

        pe_bytes = _compile_win64_c_to_pe(c_src, "O2", pic=True)
        _, pe_crate = lift_dropin_binary(pe_bytes, module_name="subword_pe")

        for args in (
            [0x1122334455660000, 0xAABBCCDDEEFF0000],
            [0x0000000000008080, 0xFFFFFFFFFFFF007F],
            [0xDEADBEEFCAFE8001, 0x123456789ABC7FFE],
            [0x010203040506FFFF, 0xF0E0D0C0B0A00001],
            [0x0000000000000080, 0x0000000000000080],
        ):
            oracle = run_dropin_crate(elf_crate, "subword_classify", args)
            elf_native = _run_materialized_native(elf_crate, "subword_classify", args)
            pe_native = _run_materialized_native(pe_crate, "subword_classify", args)
            self.assertEqual(elf_native, oracle)
            self.assertEqual(pe_native, oracle)

    def test_subword_cmp_test_fail_closed(self) -> None:
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        bad_cases = [
            ("cmp_w0", [Microop(MicroopKind.CMP_R, [rax, rsi, Operand.imm(0)]), Microop(MicroopKind.RET, [])], "unsupported CMP_R width"),
            ("cmp_w4", [Microop(MicroopKind.CMP_R, [rax, rsi, Operand.imm(4)]), Microop(MicroopKind.RET, [])], "unsupported CMP_R width"),
            ("cmp_w24", [Microop(MicroopKind.CMP_R, [rax, rsi, Operand.imm(24)]), Microop(MicroopKind.RET, [])], "unsupported CMP_R width"),
            ("cmp_w128", [Microop(MicroopKind.CMP_R, [rax, rsi, Operand.imm(128)]), Microop(MicroopKind.RET, [])], "unsupported CMP_R width"),
            ("test_w0", [Microop(MicroopKind.TEST_R, [rax, rsi, Operand.imm(0)]), Microop(MicroopKind.RET, [])], "unsupported TEST_R width"),
            ("test_w4", [Microop(MicroopKind.TEST_R, [rax, rsi, Operand.imm(4)]), Microop(MicroopKind.RET, [])], "unsupported TEST_R width"),
            ("test_w24", [Microop(MicroopKind.TEST_R, [rax, rsi, Operand.imm(24)]), Microop(MicroopKind.RET, [])], "unsupported TEST_R width"),
            ("test_w128", [Microop(MicroopKind.TEST_R, [rax, rsi, Operand.imm(128)]), Microop(MicroopKind.RET, [])], "unsupported TEST_R width"),
            ("cmp_w8_hi", [Microop(MicroopKind.CMP_R, [rax, Operand.imm(256), Operand.imm(8)]), Microop(MicroopKind.RET, [])], "CMP_R width=8 imm out of 8-bit range"),
            ("cmp_w8_lo", [Microop(MicroopKind.CMP_R, [rax, Operand.imm(-129), Operand.imm(8)]), Microop(MicroopKind.RET, [])], "CMP_R width=8 imm out of 8-bit range"),
            ("cmp_w16_hi", [Microop(MicroopKind.CMP_R, [rax, Operand.imm(65536), Operand.imm(16)]), Microop(MicroopKind.RET, [])], "CMP_R width=16 imm out of 16-bit range"),
            ("cmp_w16_lo", [Microop(MicroopKind.CMP_R, [rax, Operand.imm(-32769), Operand.imm(16)]), Microop(MicroopKind.RET, [])], "CMP_R width=16 imm out of 16-bit range"),
            ("test_w8_hi", [Microop(MicroopKind.TEST_R, [rax, Operand.imm(256), Operand.imm(8)]), Microop(MicroopKind.RET, [])], "TEST_R width=8 imm out of 8-bit range"),
            ("test_w8_lo", [Microop(MicroopKind.TEST_R, [rax, Operand.imm(-129), Operand.imm(8)]), Microop(MicroopKind.RET, [])], "TEST_R width=8 imm out of 8-bit range"),
            ("test_w16_hi", [Microop(MicroopKind.TEST_R, [rax, Operand.imm(65536), Operand.imm(16)]), Microop(MicroopKind.RET, [])], "TEST_R width=16 imm out of 16-bit range"),
            ("test_w16_lo", [Microop(MicroopKind.TEST_R, [rax, Operand.imm(-32769), Operand.imm(16)]), Microop(MicroopKind.RET, [])], "TEST_R width=16 imm out of 16-bit range"),
        ]
        for name, mops, regex in bad_cases:
            with self.subTest(case=name):
                fn = MicroopFn(name=name, microops=mops)
                crate = MicroopCrate(
                    name="c", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, name)

    def test_not_r_physical_virtual_and_flag_preservation_parity(self) -> None:
        """NOT_R 64-bit bitwise complement across physical GPRs, high GPRs (R12),
        virtual GPRs (GPR16), and live-flag preservation across CMP_R -> NOT_R -> BR_IF."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        r12 = Operand.reg(PhysReg(RegClass.GPR, 12))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        interp = MicroopInterpreter()

        for val in (0, 1, -1, 0x0123456789ABCDEF, 0x8000000000000000, 0x7FFFFFFFFFFFFFFF):
            for label, mops in (
                (
                    "not_rax",
                    [
                        Microop(MicroopKind.MOV_R, [rax, rdi]),
                        Microop(MicroopKind.NOT_R, [rax]),
                        Microop(MicroopKind.RET, []),
                    ],
                ),
                (
                    "not_r12",
                    [
                        Microop(MicroopKind.MOV_R, [r12, rdi]),
                        Microop(MicroopKind.NOT_R, [r12]),
                        Microop(MicroopKind.MOV_R, [rax, r12]),
                        Microop(MicroopKind.RET, []),
                    ],
                ),
                (
                    "not_g16",
                    [
                        Microop(MicroopKind.MOV_R, [g16, rdi]),
                        Microop(MicroopKind.NOT_R, [g16]),
                        Microop(MicroopKind.MOV_R, [rax, g16]),
                        Microop(MicroopKind.RET, []),
                    ],
                ),
            ):
                with self.subTest(case=label, val=hex(val & 0xFFFFFFFFFFFFFFFF)):
                    crate = MicroopCrate(
                        name=label,
                        target=Target.X86_64Linux,
                        modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=b""))],
                    )
                    self.assertEqual(
                        _run_materialized_native(crate, "f", [val]),
                        interp.run(crate, entry="f", args=[val]),
                    )

        # Verify NOT_R preserves all live CMP_R flags (hardware NOT does not touch RFLAGS).
        for cc in (CC_EQ, CC_NE, CC_LT, CC_ULT):
            mops = [
                Microop(MicroopKind.MOV_R, [g16, rdi]),
                Microop(MicroopKind.CMP_R, [rdi, rsi, Operand.imm(64)]),
                Microop(MicroopKind.NOT_R, [g16]),
                Microop(MicroopKind.BR_IF, [Operand.label(6), Operand.cond(cc)]),
                Microop(MicroopKind.MOV_R, [rax, g16]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.MOV_R, [rax, g16]),
                Microop(MicroopKind.XOR_R, [rax, Operand.imm(0x5A)]),
                Microop(MicroopKind.RET, []),
            ]
            crate = MicroopCrate(
                name=f"not_flags_{cc}",
                target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=b""))],
            )
            for a, b in ((5, 5), (3, 10), (-4, 2), (0xFFFFFFFFFFFFFFFF, 1)):
                with self.subTest(cc=cc, a=a, b=b):
                    self.assertEqual(
                        _run_materialized_native(crate, "f", [a, b]),
                        interp.run(crate, entry="f", args=[a, b]),
                    )

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_gcc_elf64_and_pe32plus_not_sha256_ch_native_parity(self) -> None:
        """End-to-end: GCC -O2 SHA-256 Ch(x,y,z) + 8/16/32/64-bit bitwise complement
        compiled to BOTH Linux ELF64 and Windows PE32+ -> MOM -> native ELF64 parity."""
        c_src = r"""
#include <stdint.h>

uint64_t sha256_ch_and_not(uint64_t x, uint64_t y, uint64_t z) {
    uint64_t ch64 = (x & y) ^ ((~x) & z);
    uint32_t ch32 = ((uint32_t)x & (uint32_t)y) ^ ((~(uint32_t)x) & (uint32_t)z);
    uint16_t n16 = (uint16_t)(~(uint16_t)y);
    uint8_t n8 = (uint8_t)(~(uint8_t)z);
    return ch64 ^ ((uint64_t)ch32 << 1) ^ ((uint64_t)n16 << 16) ^ (uint64_t)n8;
}
"""
        elf_bytes = _compile_linux_elf_obj(c_src, "O2")
        _, elf_crate = lift_dropin_binary(elf_bytes, module_name="not_elf")
        all_kinds = {
            m.kind
            for mod in elf_crate.modules
            for fn in mod.functions
            for m in fn.microops
        }
        self.assertIn(MicroopKind.NOT_R, all_kinds)

        pe_bytes = _compile_win64_c_to_pe(c_src, "O2", pic=True)
        _, pe_crate = lift_dropin_binary(pe_bytes, module_name="not_pe")

        for args in (
            [0, 0, 0],
            [0xFFFFFFFFFFFFFFFF, 0x0123456789ABCDEF, 0xFEDCBA9876543210],
            [0x6A09E667BB67AE85, 0x3C6EF372A54FF53A, 0x510E527F9B05688C],
            [0x8000000000000001, 0x5555555555555555, 0xAAAAAAAAAAAAAAAA],
        ):
            oracle = run_dropin_crate(elf_crate, "sha256_ch_and_not", args)
            elf_native = _run_materialized_native(elf_crate, "sha256_ch_and_not", args)
            pe_native = _run_materialized_native(pe_crate, "sha256_ch_and_not", args)
            self.assertEqual(elf_native, oracle)
            self.assertEqual(pe_native, oracle)

    def test_not_r_fail_closed(self) -> None:
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        bad_cases = [
            ("arity_0", [Microop(MicroopKind.NOT_R, []), Microop(MicroopKind.RET, [])], "NOT_R expects 1 operand"),
            ("arity_2", [Microop(MicroopKind.NOT_R, [rax, rsi]), Microop(MicroopKind.RET, [])], "NOT_R expects 1 operand"),
            ("imm_op", [Microop(MicroopKind.NOT_R, [Operand.imm(1)]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
            ("mem_op", [Microop(MicroopKind.NOT_R, [Operand.mem(PhysReg(RegClass.GPR, 4), 0)]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
        ]
        for name, mops, regex in bad_cases:
            with self.subTest(case=name):
                fn = MicroopFn(name=name, microops=mops)
                crate = MicroopCrate(
                    name="c", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, name)

    def test_atomic_store_fadd_cas_32_and_64_bit_parity(self) -> None:
        """32/64-bit ATOMIC_STORE, ATOMIC_FADD, ATOMIC_CAS across RSP/R12/R13/GPR16
        bases, virtual GPR17 src, 32-bit zero extension, CAS match/mismatch, and flags."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        r12 = Operand.reg(PhysReg(RegClass.GPR, 12))
        r13 = Operand.reg(PhysReg(RegClass.GPR, 13))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))
        rsp_reg = PhysReg(RegClass.GPR, 4)
        r12_reg = PhysReg(RegClass.GPR, 12)
        r13_reg = PhysReg(RegClass.GPR, 13)
        g16_reg = PhysReg(RegClass.GPR, 16)
        interp = MicroopInterpreter()

        def _check(name: str, mops: list[Microop], args: list[int]) -> None:
            crate = MicroopCrate(
                name=name,
                target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=b""))],
            )
            self.assertEqual(
                _run_materialized_native(crate, "f", args),
                interp.run(crate, entry="f", args=args),
                f"{name} args={args}",
            )

        # 1. ATOMIC_STORE (32-bit zero-extension + 64-bit + RSP/R12/R13/GPR16 bases + live flags)
        for width in (4, 8):
            for base_name, setup, mem_op in (
                ("rsp_m16", [], Operand.mem(rsp_reg, -16)),
                ("r12_0", [Microop(MicroopKind.LEA, [r12, Operand.mem(rsp_reg, -16)])], Operand.mem(r12_reg, 0)),
                ("r13_8", [Microop(MicroopKind.LEA, [r13, Operand.mem(rsp_reg, -24)])], Operand.mem(r13_reg, 8)),
                ("g16_0", [Microop(MicroopKind.LEA, [g16, Operand.mem(rsp_reg, -16)])], Operand.mem(g16_reg, 0)),
            ):
                _check(
                    f"atomic_store_w{width}_{base_name}",
                    [
                        *setup,
                        Microop(MicroopKind.STORE_R, [mem_op, rdi, Operand.imm(8)]),
                        Microop(MicroopKind.MOV_R, [g17, rsi]),
                        Microop(MicroopKind.ATOMIC_STORE, [mem_op, g17, Operand.imm(width)]),
                        Microop(MicroopKind.LOAD_R, [rax, mem_op, Operand.imm(8)]),
                        Microop(MicroopKind.SHL_R, [rax, Operand.imm(1)]),
                        Microop(MicroopKind.XOR_R, [rax, g17]),
                        Microop(MicroopKind.RET, []),
                    ],
                    [0xDEADBEEF89ABCDEF, 0x1122334455667788],
                )

        # Live CMP_R flags must survive ATOMIC_STORE (memory XCHG is flag-inert).
        for cc in (CC_EQ, CC_NE, CC_LT, CC_ULT):
            mops = [
                Microop(MicroopKind.STORE_R, [Operand.mem(rsp_reg, -16), rdi, Operand.imm(8)]),
                Microop(MicroopKind.CMP_R, [rdi, rsi, Operand.imm(64)]),
                Microop(MicroopKind.MOV_R, [g17, rsi]),
                Microop(MicroopKind.ATOMIC_STORE, [Operand.mem(rsp_reg, -16), g17, Operand.imm(8)]),
                Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(cc)]),
                Microop(MicroopKind.MOV_R, [rax, g17]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.MOV_R, [rax, g17]),
                Microop(MicroopKind.XOR_R, [rax, Operand.imm(0xA5)]),
                Microop(MicroopKind.RET, []),
            ]
            for a, b in ((5, 5), (2, 9), (-3, 4), (0xFFFFFFFFFFFFFFFF, 1)):
                _check(f"atomic_store_flags_{cc}", mops, [a, b])

        # 2. ATOMIC_FADD (32/64-bit, old-value return, updated memory, and arithmetic flags)
        for width in (4, 8):
            for cc in (CC_EQ, CC_NE, CC_LT, CC_ULT):
                mops = [
                    Microop(MicroopKind.STORE_R, [Operand.mem(rsp_reg, -16), rdi, Operand.imm(8)]),
                    Microop(MicroopKind.MOV_R, [g17, rsi]),
                    Microop(MicroopKind.ATOMIC_FADD, [Operand.mem(rsp_reg, -16), g17, Operand.imm(width)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(cc)]),
                    Microop(MicroopKind.LOAD_R, [rax, Operand.mem(rsp_reg, -16), Operand.imm(8)]),
                    Microop(MicroopKind.XOR_R, [rax, g17]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.LOAD_R, [rax, Operand.mem(rsp_reg, -16), Operand.imm(8)]),
                    Microop(MicroopKind.XOR_R, [rax, g17]),
                    Microop(MicroopKind.XOR_R, [rax, Operand.imm(0x55AA)]),
                    Microop(MicroopKind.RET, []),
                ]
                for init, addend in (
                    (0x11223344FFFFFFF0, 0x20),
                    (0x000000007FFFFFFF, 1),
                    (0xFFFFFFFFFFFFFFFF, 1),
                    (10, -10),
                ):
                    _check(f"atomic_fadd_w{width}_cc{cc}", mops, [init, addend])

        # 3. ATOMIC_CAS (32/64-bit, match + mismatch, RAX reload/preservation, flags)
        for width in (4, 8):
            for cc in (CC_EQ, CC_NE, CC_LT, CC_ULT):
                mops = [
                    Microop(MicroopKind.STORE_R, [Operand.mem(rsp_reg, -16), rdi, Operand.imm(8)]),
                    Microop(MicroopKind.MOV_R, [rax, rsi]),
                    Microop(MicroopKind.LOAD_IMM, [g17, Operand.imm(0xCAFEBABE12345678)]),
                    Microop(MicroopKind.ATOMIC_CAS, [Operand.mem(rsp_reg, -16), g17, Operand.imm(width)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(8), Operand.cond(cc)]),
                    Microop(MicroopKind.LOAD_R, [r12, Operand.mem(rsp_reg, -16), Operand.imm(8)]),
                    Microop(MicroopKind.XOR_R, [rax, r12]),
                    Microop(MicroopKind.RET, []),
                    Microop(MicroopKind.LOAD_R, [r12, Operand.mem(rsp_reg, -16), Operand.imm(8)]),
                    Microop(MicroopKind.XOR_R, [rax, r12]),
                    Microop(MicroopKind.XOR_R, [rax, Operand.imm(0x33CC)]),
                    Microop(MicroopKind.RET, []),
                ]
                # Both match (low 32 bits equal even when upper 32 differ for w=4) and mismatch cases
                for mem_init, expected_rax in (
                    (0x11223344AABBCCDD, 0x11223344AABBCCDD),
                    (0x11223344AABBCCDD, 0x99887766AABBCCDD),
                    (0x0000000080000000, 0x000000007FFFFFFF),
                    (0x0000000000000005, 0x0000000000000009),
                ):
                    _check(f"atomic_cas_w{width}_cc{cc}", mops, [mem_init, expected_rax])

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_gcc_elf64_and_pe32plus_atomics_native_parity(self) -> None:
        """End-to-end: GCC -O2 C11 atomic exchange, fetch-add, and compare-exchange
        (32-bit and 64-bit) compiled to BOTH Linux ELF64 and Windows PE32+ -> MOM -> native ELF64."""
        c_src = r"""
#include <stdint.h>

uint64_t atomic_ops_kernel(uint64_t init64, uint64_t delta64, uint64_t exp64, uint64_t des64) {
    uint64_t slot64 = init64;
    uint32_t slot32 = (uint32_t)init64;

    uint64_t prev_add64 = __atomic_fetch_add(&slot64, delta64, __ATOMIC_SEQ_CST);
    uint32_t prev_add32 = __atomic_fetch_add(&slot32, (uint32_t)delta64, __ATOMIC_SEQ_CST);

    uint64_t e64 = exp64;
    int ok64 = __atomic_compare_exchange_n(&slot64, &e64, des64, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    uint32_t e32 = (uint32_t)exp64;
    int ok32 = __atomic_compare_exchange_n(&slot32, &e32, (uint32_t)des64, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);

    uint64_t old64 = __atomic_exchange_n(&slot64, des64 ^ 0x55AAULL, __ATOMIC_SEQ_CST);
    uint32_t old32 = __atomic_exchange_n(&slot32, (uint32_t)(des64 ^ 0xAA55U), __ATOMIC_SEQ_CST);

    return (prev_add64 ^ old64 ^ slot64 ^ e64)
         + ((uint64_t)(prev_add32 ^ old32 ^ slot32 ^ e32) << 1)
         + ((uint64_t)ok64 << 60)
         + ((uint64_t)ok32 << 61);
}
"""
        elf_bytes = _compile_linux_elf_obj(c_src, "O2")
        _, elf_crate = lift_dropin_binary(elf_bytes, module_name="atomics_elf")
        all_kinds = {
            m.kind
            for mod in elf_crate.modules
            for fn in mod.functions
            for m in fn.microops
        }
        self.assertIn(MicroopKind.ATOMIC_STORE, all_kinds)
        self.assertIn(MicroopKind.ATOMIC_FADD, all_kinds)
        self.assertIn(MicroopKind.ATOMIC_CAS, all_kinds)

        pe_bytes = _compile_win64_c_to_pe(c_src, "O2", pic=True)
        _, pe_crate = lift_dropin_binary(pe_bytes, module_name="atomics_pe")

        for args in (
            [100, 25, 125, 999],
            [100, 25, 124, 999],
            [0x11223344FFFFFFF0, 0x20, 0x1122334500000010, 0xCAFEBABE12345678],
            [0xFFFFFFFFFFFFFFFF, 1, 0, 42],
        ):
            oracle = run_dropin_crate(elf_crate, "atomic_ops_kernel", args)
            elf_native = _run_materialized_native(elf_crate, "atomic_ops_kernel", args)
            pe_native = _run_materialized_native(pe_crate, "atomic_ops_kernel", args)
            self.assertEqual(elf_native, oracle)
            self.assertEqual(pe_native, oracle)

    def test_atomics_fail_closed(self) -> None:
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        mem0 = Operand.mem(PhysReg(RegClass.GPR, 7), 0)
        bad_cases = [
            ("arity_1", [Microop(MicroopKind.ATOMIC_STORE, [mem0]), Microop(MicroopKind.RET, [])], "expects 2 or 3 operands"),
            ("arity_4", [Microop(MicroopKind.ATOMIC_FADD, [mem0, rsi, Operand.imm(8), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "expects 2 or 3 operands"),
            ("non_mem", [Microop(MicroopKind.ATOMIC_CAS, [rax, rsi, Operand.imm(8)]), Microop(MicroopKind.RET, [])], "ops\\[0\\] must be mem"),
            ("non_gpr_src", [Microop(MicroopKind.ATOMIC_STORE, [mem0, Operand.imm(1), Operand.imm(8)]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
            ("non_imm_width", [Microop(MicroopKind.ATOMIC_FADD, [mem0, rsi, rax]), Microop(MicroopKind.RET, [])], "width operand must be imm"),
            ("width_1", [Microop(MicroopKind.ATOMIC_STORE, [mem0, rsi, Operand.imm(1)]), Microop(MicroopKind.RET, [])], "unsupported ATOMIC_STORE width"),
            ("width_2", [Microop(MicroopKind.ATOMIC_FADD, [mem0, rsi, Operand.imm(2)]), Microop(MicroopKind.RET, [])], "unsupported ATOMIC_FADD width"),
            ("width_16", [Microop(MicroopKind.ATOMIC_CAS, [mem0, rsi, Operand.imm(16)]), Microop(MicroopKind.RET, [])], "unsupported ATOMIC_CAS width"),
            ("disp_oob", [Microop(MicroopKind.ATOMIC_CAS, [Operand.mem(PhysReg(RegClass.GPR, 7), 1 << 32), rsi, Operand.imm(8)]), Microop(MicroopKind.RET, [])], "out of 32-bit signed range"),
        ]
        for name, mops, regex in bad_cases:
            with self.subTest(case=name):
                fn = MicroopFn(name=name, microops=mops)
                crate = MicroopCrate(
                    name="c", target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, name)

    def test_cc_sign_js_jns_all_widths_and_invalid_cc_fail_closed(self) -> None:
        """BR_IF with cc=14 (CC_S/JS) and cc=15 (CC_NS/JNS) after CMP_R and TEST_R
        at widths 8, 16, 32, and 64, including signed overflow where SF != OF."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        interp = MicroopInterpreter()

        width_cases = {
            8: (
                (0x1100, 0x2200),
                (0x007F, 0x00FF),  # 127 - (-1) = 128 -> SF=1, OF=1 (JS != JL!)
                (0x0080, 0x0001),  # -128 - 1 = 127 -> SF=0, OF=1 (JNS != JGE!)
                (0x0080, 0x0080),
                (0x00FF, 0x0080),
            ),
            16: (
                (0x0000, 0x0000),
                (0x7FFF, 0xFFFF),  # SF=1, OF=1
                (0x8000, 0x0001),  # SF=0, OF=1
                (0x8000, 0x8000),
                (0xFFFF, 0x8000),
            ),
            32: (
                (0, 0),
                (0x7FFFFFFF, 0xFFFFFFFF),  # SF=1, OF=1
                (0x80000000, 1),           # SF=0, OF=1
                (0x80000000, 0x80000000),
                (0xFFFFFFFF, 0x80000000),
            ),
            64: (
                (0, 0),
                (0x7FFFFFFFFFFFFFFF, -1),   # SF=1, OF=1
                (-0x8000000000000000, 1),   # SF=0, OF=1
                (-0x8000000000000000, -0x8000000000000000),
                (-1, -0x8000000000000000),
            ),
        }

        for width, pairs in width_cases.items():
            for kind in (MicroopKind.CMP_R, MicroopKind.TEST_R):
                for cc in (14, 15):
                    mops = [
                        Microop(kind, [rdi, rsi, Operand.imm(width)]),
                        Microop(MicroopKind.BR_IF, [Operand.label(4), Operand.cond(cc)]),
                        Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(0)]),
                        Microop(MicroopKind.RET, []),
                        Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(1)]),
                        Microop(MicroopKind.RET, []),
                    ]
                    crate = MicroopCrate(
                        name=f"cc{cc}_{kind.name}_w{width}",
                        target=Target.X86_64Linux,
                        modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=b""))],
                    )
                    for a, b in pairs:
                        with self.subTest(width=width, kind=kind.name, cc=cc, a=a, b=b):
                            self.assertEqual(
                                _run_materialized_native(crate, "f", [a, b]),
                                interp.run(crate, entry="f", args=[a, b]),
                            )

        # Invalid condition codes must remain fail-closed.
        for bad_cc in (-1, 16, 99):
            with self.subTest(bad_cc=bad_cc):
                mops = [
                    Microop(MicroopKind.CMP_R, [rdi, rsi, Operand.imm(64)]),
                    Microop(MicroopKind.BR_IF, [Operand.label(2), Operand.cond(bad_cc)]),
                    Microop(MicroopKind.RET, []),
                ]
                crate = MicroopCrate(
                    name=f"bad_cc_{bad_cc}",
                    target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, f"unsupported BR_IF cc {bad_cc}"):
                    materialize_crate_to_elf64(crate, "f")

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for native vs MOM parity tests")
    def test_three_north_stars_elf64_and_pe32plus_native_parity(self) -> None:
        """End-to-end 3-North-Star (OS, Blockchain, Inference) GCC -O2 kernels compiled to
        BOTH Linux ELF64 and Windows PE32+ -> MOM -> native ELF64 -> host CPU parity."""
        os_src = r"""
#include <stdint.h>

uint64_t os_alloc_page(uint64_t bitmap, uint64_t lock_init) {
    uint64_t lock = lock_init;
    uint64_t exp = 0;
    if (!__atomic_compare_exchange_n(&lock, &exp, 1, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return ~0ULL;
    uint64_t free_mask = ~bitmap;
    uint64_t slot = free_mask ? (uint64_t)__builtin_ctzll(free_mask) : 64ULL;
    uint64_t updated = bitmap | (slot < 64ULL ? (1ULL << slot) : 0ULL);
    __atomic_exchange_n(&lock, 0, __ATOMIC_RELEASE);
    return (slot << 56) ^ updated;
}
"""
        blockchain_src = r"""
#include <stdint.h>

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}

uint64_t sha256_round(uint64_t a_b, uint64_t c_d, uint64_t e_f, uint64_t g_h, uint64_t kw) {
    uint32_t a = (uint32_t)a_b, b = (uint32_t)(a_b >> 32);
    uint32_t c = (uint32_t)c_d, d = (uint32_t)(c_d >> 32);
    uint32_t e = (uint32_t)e_f, f = (uint32_t)(e_f >> 32);
    uint32_t g = (uint32_t)g_h, h = (uint32_t)(g_h >> 32);
    uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t temp1 = h + S1 + ch + (uint32_t)kw;
    uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t temp2 = S0 + maj;
    uint32_t new_a = temp1 + temp2;
    uint32_t new_e = d + temp1;
    return ((uint64_t)new_e << 32) | new_a;
}
"""
        inference_src = r"""
#include <stdint.h>

int64_t qdot_relu_packed(uint64_t w_pack, uint64_t x_pack, int64_t bias) {
    int64_t acc = bias;
    for (int i = 0; i < 8; i++) {
        int8_t w = (int8_t)((w_pack >> (i * 8)) & 0xFF);
        int8_t x = (int8_t)((x_pack >> (i * 8)) & 0xFF);
        acc += (int64_t)w * (int64_t)x;
    }
    return acc > 0 ? acc : 0;
}
"""
        stars = (
            (
                "os",
                "os_alloc_page",
                os_src,
                {MicroopKind.ATOMIC_CAS, MicroopKind.ATOMIC_STORE, MicroopKind.BTS_R},
                False,
                (
                    [0x000000000000000F, 0],
                    [0xFFFFFFFFFFFFFFFF, 0],
                    [0x000000000000000F, 1],
                ),
            ),
            (
                "blockchain",
                "sha256_round",
                blockchain_src,
                {MicroopKind.ROR_R, MicroopKind.NOT_R},
                False,
                (
                    [0x6A09E667BB67AE85, 0x3C6EF372A54FF53A, 0x510E527F9B05688C, 0x1F83D9AB5BE0CD19, 0x428A2F98],
                    [0x0123456789ABCDEF, 0xFEDCBA9876543210, 0x1111222233334444, 0x5555666677778888, 0x71374491],
                ),
            ),
            (
                "inference",
                "qdot_relu_packed",
                inference_src,
                {MicroopKind.MUL_R, MicroopKind.BR_IF},
                True,
                (
                    [0x0102030405060708, 0x0101010101010101, 10],
                    [0xFFFEFCF8F0E0C080, 0x0202020202020202, 5],
                    [0x7F7F7F7F7F7F7F7F, 0x8080808080808080, 100000],
                ),
            ),
        )

        for star, entry, src, req_kinds, require_sign_cc, arg_sets in stars:
            elf_bytes = _compile_linux_elf_obj(src, "O2")
            pe_bytes = _compile_win64_c_to_pe(src, "O2", pic=True)
            _, elf_crate = lift_dropin_binary(elf_bytes, module_name=f"{star}_elf")
            _, pe_crate = lift_dropin_binary(pe_bytes, module_name=f"{star}_pe")

            for fmt_name, crate in (("elf64", elf_crate), ("pe32+", pe_crate)):
                mops = [m for mod in crate.modules for fn in mod.functions for m in fn.microops]
                kinds = {m.kind for m in mops}
                for rk in req_kinds:
                    self.assertIn(rk, kinds, f"{star}[{fmt_name}] missing expected {rk.name}")
                if require_sign_cc:
                    sign_ccs = {
                        int(m.operands[1].value)
                        for m in mops
                        if m.kind is MicroopKind.BR_IF and len(m.operands) >= 2 and int(m.operands[1].value) in (14, 15)
                    }
                    self.assertTrue(sign_ccs, f"{star}[{fmt_name}] expected lifted BR_IF CC_S/CC_NS (14/15)")

            for args in arg_sets:
                with self.subTest(star=star, args=args):
                    oracle = run_dropin_crate(elf_crate, entry, args)
                    self.assertEqual(_run_materialized_native(elf_crate, entry, args), oracle)
                    self.assertEqual(_run_materialized_native(pe_crate, entry, args), oracle)

    def test_duplicate_function_names_and_entry_arg_validation_fail_closed(self) -> None:
        """Duplicate function names and malformed/out-of-range/excessive entry args fail closed."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        fn_a = MicroopFn(name="dup_fn", microops=[Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(1)]), Microop(MicroopKind.RET, [])])
        fn_b = MicroopFn(name="dup_fn", microops=[Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(2)]), Microop(MicroopKind.RET, [])])
        dup_crate = MicroopCrate(
            name="dup_c",
            target=Target.X86_64Linux,
            modules=[MicroopModule(name="dup_m", functions=[fn_a, fn_b], data_segment=DataSegment(data=b""))],
        )
        with self.assertRaisesRegex(MaterializeError, "Duplicate function name 'dup_fn'"):
            materialize_crate_to_elf64(dup_crate, "dup_fn")

        ok_crate = MicroopCrate(
            name="ok_c",
            target=Target.X86_64Linux,
            modules=[MicroopModule(name="ok_m", functions=[fn_a], data_segment=DataSegment(data=b""))],
        )
        bad_arg_cases = [
            ("bool_true", [True], "must be an int"),
            ("bool_false", [False], "must be an int"),
            ("str_arg", ["42"], "must be an int"),
            ("float_arg", [1.5], "must be an int"),
            ("none_arg", [None], "must be an int"),
            ("non_seq", "123", "must be a list or tuple"),
            ("below_i64_min", [-(1 << 63) - 1], "outside 64-bit integer range"),
            ("above_u64_max", [1 << 64], "outside 64-bit integer range"),
            ("too_many_args", [0] * 65, "Too many entry arguments"),
        ]
        for label, bad_args, regex in bad_arg_cases:
            with self.subTest(case=label):
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(ok_crate, "dup_fn", bad_args)  # type: ignore[arg-type]

    def test_64bit_edge_args_and_8arg_sysv_win64_stack_parity(self) -> None:
        """Exact 64-bit boundary values (-2^63, 2^63-1, 2^64-1) and 8-argument SysV/Win64
        stack-argument passing match interpreter and native ELF64 execution."""
        c_src = """
#include <stdint.h>
uint64_t weighted_sum8(
    uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7
) {
    return a0 + a1 * 2ULL + a2 * 3ULL + a3 * 5ULL
         + a4 * 7ULL + a5 * 11ULL + a6 * 13ULL + a7 * 17ULL;
}
"""
        elf_bytes = _compile_linux_elf_obj(c_src, "O2")
        pe_bytes = _compile_win64_c_to_pe(c_src, "O2", pic=True)
        _, elf_crate = lift_dropin_binary(elf_bytes, module_name="sum8_elf")
        _, pe_crate = lift_dropin_binary(pe_bytes, module_name="sum8_pe")

        arg_sets = [
            [1, 2, 3, 4, 5, 6, 7, 8],
            [-(1 << 63), (1 << 63) - 1, (1 << 64) - 1, 0, -1, 42, -(1 << 63), (1 << 64) - 1],
            [0x1111111111111111, 0x2222222222222222, 0x3333333333333333, 0x4444444444444444,
             0x5555555555555555, 0x6666666666666666, 0x7777777777777777, 0x8888888888888888],
        ]
        for args in arg_sets:
            with self.subTest(args=args):
                oracle = run_dropin_crate(elf_crate, "weighted_sum8", args)
                self.assertEqual(run_dropin_crate(pe_crate, "weighted_sum8", args), oracle)
                self.assertEqual(_run_materialized_native(elf_crate, "weighted_sum8", args), oracle)
                self.assertEqual(_run_materialized_native(pe_crate, "weighted_sum8", args), oracle)

    def _assert_mantleos_elf_admit(
        self,
        elf_bytes: bytes,
        *,
        expect_data_vaddr: int | None = None,
    ) -> dict[str, object]:
        """Strict Python mirror of MantleOS kernel elf_admit + build_release.validate_app."""
        self.assertGreaterEqual(len(elf_bytes), 64)
        self.assertEqual(elf_bytes[:6], b"\x7fELF\x02\x01")
        hdr = struct.unpack_from("<16sHHIQQQIHHHHHH", elf_bytes, 0)
        e_type, e_machine, e_version, e_entry, e_phoff = hdr[1], hdr[2], hdr[3], hdr[4], hdr[5]
        e_ehsize, e_phentsize, e_phnum = hdr[8], hdr[9], hdr[10]
        self.assertEqual(e_type, 2)        # ET_EXEC
        self.assertEqual(e_machine, 62)    # EM_X86_64
        self.assertEqual(e_version, 1)
        self.assertEqual(e_ehsize, 64)
        self.assertEqual(e_phentsize, 56)
        self.assertGreaterEqual(e_phoff, 64)
        self.assertGreaterEqual(e_phnum, 1)
        self.assertLessEqual(e_phnum, 64)
        self.assertLessEqual(e_phoff + e_phnum * e_phentsize, len(elf_bytes))

        loads: list[tuple[int, int, int, int, int]] = []  # (va, memsz, filesz, off, flags)
        note_ok = False
        entry_ok = False
        code_seg: tuple[int, int, int] | None = None

        for i in range(e_phnum):
            p_type, p_flags, p_off, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
                "<IIQQQQQQ", elf_bytes, e_phoff + i * e_phentsize
            )
            self.assertNotIn(p_type, (2, 3), "PT_DYNAMIC and PT_INTERP are forbidden in MantleOS")
            self.assertLessEqual(p_off + p_filesz, len(elf_bytes))
            if p_type == 1:  # PT_LOAD
                self.assertNotEqual(p_flags & 3, 3, "W^X violation in PT_LOAD")
                self.assertLessEqual(p_filesz, p_memsz)
                self.assertGreaterEqual(p_vaddr, MANTLEOS_CODE_VADDR)
                self.assertLessEqual(p_vaddr + p_memsz, MANTLEOS_LOAD_LIMIT)
                if p_filesz > 0:
                    self.assertEqual(p_off % 0x1000, p_vaddr % 0x1000)
                self.assertNotIn(p_vaddr, (FS_TLS_BASE, GS_TLS_BASE))
                loads.append((p_vaddr, p_memsz, p_filesz, p_off, p_flags))
                if (p_flags & 1) and (p_vaddr <= e_entry < p_vaddr + p_memsz):
                    entry_ok = True
                    code_seg = (p_vaddr, p_off, p_filesz)
            elif p_type == 4:  # PT_NOTE
                self.assertEqual(p_filesz, len(MANTLEOS_UBMETA_NOTE))
                note_raw = elf_bytes[p_off : p_off + p_filesz]
                self.assertEqual(note_raw, MANTLEOS_UBMETA_NOTE)
                namesz, descsz, typn = struct.unpack_from("<III", note_raw, 0)
                self.assertEqual((namesz, descsz, typn), (8, 16, 1))
                self.assertEqual(note_raw[12:20], b"UBELoER\x00")
                self.assertEqual(struct.unpack_from("<IIII", note_raw, 20), (1, 0, 23, 0))
                note_ok = True

        self.assertTrue(entry_ok, "e_entry not inside executable PT_LOAD")
        self.assertTrue(note_ok, "missing valid .note.ubmeta PT_NOTE")
        assert code_seg is not None

        # Zero overlap across PT_LOADs (page-level and byte-level)
        page_ranges: list[tuple[int, int]] = []
        for va, memsz, _fsz, _off, _flg in loads:
            p0 = va & ~0xFFF
            p1 = (va + memsz + 0xFFF) & ~0xFFF
            for o0, o1 in page_ranges:
                self.assertFalse(p0 < o1 and o0 < p1, f"overlapping PT_LOADs: 0x{p0:x}..0x{p1:x} vs 0x{o0:x}..0x{o1:x}")
            page_ranges.append((p0, p1))

        # Scratch PT_LOAD present at MANTLEOS_SCRATCH_BASE
        scratch_segs = [s for s in loads if s[0] == MANTLEOS_SCRATCH_BASE]
        self.assertEqual(len(scratch_segs), 1)
        self.assertEqual(scratch_segs[0][1], 0x1000)
        self.assertEqual(scratch_segs[0][2], 0)
        self.assertEqual(scratch_segs[0][4], 6)

        if expect_data_vaddr is not None:
            data_segs = [s for s in loads if s[0] == expect_data_vaddr]
            self.assertEqual(len(data_segs), 1)
            self.assertEqual(data_segs[0][4], 6)

        # Inspect _start harness: ends with int 0x80 (write), int 0x80 (exit), hlt (0xF4)
        code_va, code_off, code_fsz = code_seg
        entry_off = code_off + (e_entry - code_va)
        code_tail = elf_bytes[entry_off : code_off + code_fsz]
        hlt_idx = code_tail.index(b"\xcd\x80\xf4") + 3
        harness = code_tail[:hlt_idx]
        self.assertEqual(harness.count(b"\xcd\x80"), 2, "expected write+exit int 0x80 in MantleOS _start harness")
        self.assertNotIn(b"\x0f\x05", harness, "Linux syscall opcode 0F 05 must not appear in MantleOS _start harness")

        return {
            "e_entry": e_entry,
            "loads": loads,
            "harness": harness,
            "code_bytes": code_tail,
        }

    def test_mantleos_profile_linux_default_byte_identical(self) -> None:
        """Default os_profile='linux' remains byte-for-byte identical to implicit default."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        fn = MicroopFn(
            name="add1",
            microops=[
                Microop(MicroopKind.MOV_R, [rax, rdi]),
                Microop(MicroopKind.ADD_R, [rax, Operand.imm(1)]),
                Microop(MicroopKind.RET, []),
            ],
        )
        crate = MicroopCrate(
            name="id_c",
            target=Target.X86_64Linux,
            modules=[MicroopModule(name="id_m", functions=[fn], data_segment=DataSegment(data=b""))],
        )
        implicit = materialize_crate_to_elf64(crate, "add1", [41])
        explicit = materialize_crate_to_elf64(crate, "add1", [41], os_profile="linux")
        self.assertEqual(implicit, explicit)
        self.assertEqual(_run_materialized_native(crate, "add1", [41]), 42)

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for real drop-in ELF64/PE32+ MantleOS tests")
    def test_mantleos_profile_real_elf64_and_pe32plus_dropin_ret42_and_scalar_args(self) -> None:
        """Real GCC-compiled ELF64 and Win64 PE32+ binaries (ret42 + scalar args) lifted via
        native_dropin.materialize_dropin_binary(..., os_profile='mantleos') satisfy MantleOS
        kernel elf_admit + .note.ubmeta + ABI v1 int 0x80 harness invariants."""
        c_src = """
#include <stdint.h>
int64_t ret42(void) { return 42; }
int64_t add_mul(int64_t a, int64_t b) { return a * 3 + b; }
"""
        elf_obj = _compile_linux_elf_obj(c_src, "O2")
        pe_bin = _compile_win64_c_to_pe(c_src, "O2", pic=True)

        for fmt_name, bin_bytes in (("elf64", elf_obj), ("pe32+", pe_bin)):
            _, crate = lift_dropin_binary(bin_bytes, module_name=f"mantleos_{fmt_name}")
            for entry, args, expected in (("ret42", [], 42), ("add_mul", [10, 12], 42)):
                with self.subTest(fmt=fmt_name, entry=entry, args=args):
                    # Verify MOM + host Linux native oracle parity on the same lifted crate
                    self.assertEqual(run_dropin_crate(crate, entry, args), expected)
                    self.assertEqual(_run_materialized_native(crate, entry, args), expected)

                    # Materialize via real drop-in pipeline with os_profile="mantleos"
                    mantleos_elf = materialize_dropin_binary(
                        bin_bytes,
                        entry,
                        args,
                        module_name=f"mantleos_{fmt_name}",
                        os_profile="mantleos",
                    )
                    self._assert_mantleos_elf_admit(mantleos_elf)

    def test_mantleos_profile_scratch_relocation_and_in_window_data_segment(self) -> None:
        """Virtual GPRs, >i32 imm ALU, flag preservation, BT_R CF merge, ROR_R non-RCX count,
        and explicit in-window DataSegment emit MantleOS scratch addresses and zero Linux
        fixed addresses (CODE_VADDR, SCRATCH_BASE, FS_TLS_BASE, GS_TLS_BASE)."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))
        fn = MicroopFn(
            name="complex_os",
            microops=[
                Microop(MicroopKind.MOV_R, [g16, rdi]),
                Microop(MicroopKind.ADD_R, [g16, Operand.imm(0x1_0000_0001)]),  # >i32 imm temp
                Microop(MicroopKind.CMP_R, [rdi, rsi, Operand.imm(64)]),
                Microop(MicroopKind.ADD_R, [g16, Operand.imm(7)]),              # flag-preserving ALU
                Microop(MicroopKind.BT_R, [g16, Operand.imm(3), Operand.imm(8)]),   # CF-only merge
                Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(CC_EQ)]),
                Microop(MicroopKind.ROR_R, [g16, rsi, Operand.imm(8)]),         # non-RCX count save
                Microop(MicroopKind.MOV_R, [g17, g16]),
                Microop(MicroopKind.MOV_R, [rax, g17]),
                Microop(MicroopKind.RET, []),
            ],
        )
        data_base = 0x04100000
        crate = MicroopCrate(
            name="os_complex",
            target=Target.X86_64Linux,
            modules=[
                MicroopModule(
                    name="os_m",
                    functions=[fn],
                    data_segment=DataSegment(data=struct.pack("<Q", 42), data_base=data_base),
                )
            ],
        )
        mantleos_elf = materialize_crate_to_elf64(crate, "complex_os", [10, 3], os_profile="mantleos")
        info = self._assert_mantleos_elf_admit(mantleos_elf, expect_data_vaddr=data_base)
        code_bytes = info["code_bytes"]
        assert isinstance(code_bytes, (bytes, bytearray))
        # Scratch slots in [0x041D0000, 0x041D1000) must be used
        self.assertIn(struct.pack("<I", MANTLEOS_SCRATCH_BASE), code_bytes)
        # No Linux fixed base addresses may leak into emitted code
        for forbidden in (CODE_VADDR, SCRATCH_BASE, FS_TLS_BASE, GS_TLS_BASE):
            self.assertNotIn(
                struct.pack("<I", forbidden),
                code_bytes,
                f"Linux fixed address 0x{forbidden:x} leaked into MantleOS code",
            )

    def test_mantleos_profile_fail_closed_boundaries(self) -> None:
        """Unknown os_profile, missing/out-of-window/overlapping DataSegment, TLS ops,
        SYSCALL, and code-window overflow fail closed in os_profile='mantleos'."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        ok_fn = MicroopFn(
            name="f",
            microops=[Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(42)]), Microop(MicroopKind.RET, [])],
        )
        ok_crate = MicroopCrate(
            name="c",
            target=Target.X86_64Linux,
            modules=[MicroopModule(name="m", functions=[ok_fn], data_segment=DataSegment(data=b""))],
        )

        # 1. Unknown os_profile values
        for bad_profile in ("freebsd", "", "MANTLEOS", 123, None):
            with self.subTest(bad_profile=bad_profile):
                with self.assertRaisesRegex(MaterializeError, "Unsupported os_profile"):
                    materialize_crate_to_elf64(ok_crate, "f", os_profile=bad_profile)  # type: ignore[arg-type]

        # 2. DataSegment boundary rejections
        data_cases = [
            ("missing_data_base", DataSegment(data=b"\x01\x02", data_base=None), "without explicit in-window data_base"),
            ("linux_global_base", DataSegment(data=b"\x01\x02", data_base=GLOBAL_DATA_BASE), "outside MantleOS load window"),
            ("below_window", DataSegment(data=b"\x01\x02", data_base=MANTLEOS_CODE_VADDR - 0x1000), "outside MantleOS load window"),
            ("above_window", DataSegment(data=b"\x01" * 0x1000, data_base=MANTLEOS_LOAD_LIMIT - 0x800), "outside MantleOS load window"),
            ("overlaps_scratch", DataSegment(data=b"\x01\x02", data_base=MANTLEOS_SCRATCH_BASE), "overlaps scratch"),
            ("overlaps_code", DataSegment(data=b"\x01\x02", data_base=MANTLEOS_CODE_VADDR), "overlaps code"),
        ]
        for label, dseg, regex in data_cases:
            with self.subTest(data_case=label):
                crate = MicroopCrate(
                    name=label,
                    target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[ok_fn], data_segment=dseg)],
                )
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, "f", os_profile="mantleos")

        # 3. Untagged nominal-page TLS memory ops and malformed segment markers fail closed
        tls_mem_cases = [
            ("fs_mem", [Microop(MicroopKind.LOAD_R, [rax, Operand.mem(PhysReg(RegClass.GPR, 7), FS_TLS_BASE + 0x28), Operand.imm(8)]), Microop(MicroopKind.RET, [])]),
            ("gs_mem", [Microop(MicroopKind.STORE_R, [Operand.mem(PhysReg(RegClass.GPR, 7), GS_TLS_BASE + 0x30), rax, Operand.imm(8)]), Microop(MicroopKind.RET, [])]),
        ]
        for label, mops in tls_mem_cases:
            with self.subTest(tls_mem_case=label):
                crate = MicroopCrate(
                    name=label,
                    target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=mops)], data_segment=DataSegment(data=b""))],
                )
                with self.assertRaisesRegex(MaterializeError, "untagged TLS memory operand"):
                    materialize_crate_to_elf64(crate, "f", os_profile="mantleos")

        for bad_seg in ("fs", "gs", "cs", "", 123):
            with self.subTest(bad_segment=bad_seg):
                crate = MicroopCrate(
                    name="bad_seg",
                    target=Target.X86_64Linux,
                    modules=[
                        MicroopModule(
                            name="m",
                            functions=[MicroopFn(name="f", microops=[Microop(MicroopKind.NOP, [], segment=bad_seg), Microop(MicroopKind.RET, [])])],  # type: ignore[arg-type]
                            data_segment=DataSegment(data=b""),
                        )
                    ],
                )
                with self.assertRaisesRegex(MaterializeError, "segment-prefixed operation"):
                    materialize_crate_to_elf64(crate, "f", os_profile="mantleos")

        # 4. SYSCALL remains fail closed
        syscall_crate = MicroopCrate(
            name="sc",
            target=Target.X86_64Linux,
            modules=[
                MicroopModule(
                    name="m",
                    functions=[MicroopFn(name="f", microops=[Microop(MicroopKind.SYSCALL, []), Microop(MicroopKind.RET, [])])],
                    data_segment=DataSegment(data=b""),
                )
            ],
        )
        with self.assertRaisesRegex(MaterializeError, "unsupported MicroopKind SYSCALL"):
            materialize_crate_to_elf64(syscall_crate, "f", os_profile="mantleos")

        # 5. Explicit out-of-window data_base and malformed data_base values fail closed
        if shutil.which("gcc"):
            c_global = "#include <stdint.h>\nstatic int64_t g_val = 7;\nint64_t read_g(int64_t x) { g_val += x; return g_val; }\n"
            for fmt_name, bin_bytes in (
                ("elf64", _compile_linux_elf_obj(c_global, "O2")),
                ("pe32+", _compile_win64_c_to_pe(c_global, "O2", pic=True)),
            ):
                with self.subTest(dropin_global_oob=fmt_name):
                    with self.assertRaisesRegex(MaterializeError, "outside MantleOS load window"):
                        materialize_dropin_binary(
                            bin_bytes, "read_g", [1], os_profile="mantleos", data_base=GLOBAL_DATA_BASE
                        )
                for bad_db in (True, 0x04100001, 0x100, 1 << 50):
                    with self.subTest(dropin_bad_data_base=(fmt_name, bad_db)):
                        with self.assertRaisesRegex(DropinError, "data_base"):
                            materialize_dropin_binary(
                                bin_bytes, "read_g", [1], os_profile="mantleos", data_base=bad_db  # type: ignore[arg-type]
                            )
            # Linked non-PIE ET_EXEC with fixed data address cannot be relocated to MANTLEOS_DATA_BASE
            with tempfile.TemporaryDirectory(prefix="mantleos-etexec-") as td:
                src_p = Path(td) / "g.c"
                exe_p = Path(td) / "g.elf"
                src_p.write_text(
                    "#include <stdint.h>\nstatic int64_t g_val = 7;\n"
                    "int64_t read_g(int64_t x) { g_val += x; return g_val; }\n"
                    "int main(void) { return (int)read_g(1); }\n"
                )
                subprocess.run(
                    ["gcc", "-O2", "-no-pie", "-fno-PIE", str(src_p), "-o", str(exe_p)],
                    check=True,
                    capture_output=True,
                )
                with self.assertRaisesRegex(DropinError, "Cannot relocate fixed-address linked ET_EXEC"):
                    materialize_dropin_binary(
                        exe_p.read_bytes(), "read_g", [1], fn_filter=["read_g"], os_profile="mantleos"
                    )

        # 6. Code overflow past MANTLEOS_SCRATCH_BASE fails closed
        huge_nops = [Microop(MicroopKind.NOP, [])] * ((MANTLEOS_SCRATCH_BASE - MANTLEOS_CODE_VADDR) + 16)
        huge_nops.append(Microop(MicroopKind.RET, []))
        huge_crate = MicroopCrate(
            name="huge_code",
            target=Target.X86_64Linux,
            modules=[MicroopModule(name="m", functions=[MicroopFn(name="f", microops=huge_nops)], data_segment=DataSegment(data=b""))],
        )
        with self.assertRaisesRegex(MaterializeError, "exceeds MantleOS load window"):
            materialize_crate_to_elf64(huge_crate, "f", os_profile="mantleos")

    def test_mantleos_profile_segment_provenance_boundaries_and_imm_constants(self) -> None:
        """Real lifted FS/GS (0x64/0x65) instructions preserve Microop.segment provenance
        independent of offset (base-1, base, end-1, end, >end, reg-indexed/SIB multi-op),
        do not leak provenance to adjacent unprefixed instructions, fail closed in
        os_profile='mantleos' across ELF64 and PE32+ pipelines, and allow ordinary
        LOAD_IMM/ALU integer constants in the exact same numeric ranges."""
        # 1. Real lifted FS and GS boundary offsets + SIB/multi-op forms
        boundary_offsets = [
            ("base_minus_1", -1),
            ("base", 0),
            ("end_minus_1", TLS_REGION_SIZE - 1),
            ("end", TLS_REGION_SIZE),
            ("above_end", TLS_REGION_SIZE + 0x40),
        ]
        for seg_name, prefix in (("fs", 0x64), ("gs", 0x65)):
            forms: list[tuple[str, bytes]] = []
            for label, disp in boundary_offsets:
                # mov rax, seg:[disp32]; ret  ->  <prefix> 48 8b 04 25 <disp32> c3
                forms.append((f"abs_{label}", bytes([prefix, 0x48, 0x8B, 0x04, 0x25]) + struct.pack("<i", disp) + b"\xc3"))
                # mov rax, seg:[rdi + disp32]; ret  ->  <prefix> 48 8b 87 <disp32> c3
                forms.append((f"reg_{label}", bytes([prefix, 0x48, 0x8B, 0x87]) + struct.pack("<i", disp) + b"\xc3"))
            # Multi-op SIB indexed: mov rax, seg:[rdi + rsi*8 + 0x1000]; ret
            forms.append(("sib_indexed_end", bytes([prefix, 0x48, 0x8B, 0x84, 0xF7]) + struct.pack("<i", TLS_REGION_SIZE) + b"\xc3"))
            # Multi-op RMW ALU: add rax, seg:[rdi - 1]; ret
            forms.append(("rmw_add_base_minus_1", bytes([prefix, 0x48, 0x03, 0x47, 0xFF, 0xC3])))

            for form_name, code in forms:
                with self.subTest(seg=seg_name, form=form_name):
                    fn = lift_function_bytes("seg_fn", code, 0, {}, {}, {})
                    self.assertGreaterEqual(len(fn.microops), 2)
                    # Every microop before final RET came from the prefixed instruction
                    for mop in fn.microops[:-1]:
                        self.assertEqual(mop.segment, seg_name, f"missing provenance on {mop!r}")
                    # Adjacent unprefixed RET must NOT inherit segment provenance
                    self.assertIsNone(fn.microops[-1].segment)

                    crate = MicroopCrate(
                        name=f"{seg_name}_{form_name}",
                        target=Target.X86_64Linux,
                        modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                    )
                    with self.assertRaisesRegex(MaterializeError, f"segment='{seg_name}'"):
                        materialize_crate_to_elf64(crate, "seg_fn", [0, 0], os_profile="mantleos")

                    # Also verify through real PE32+ drop-in pipeline
                    pe_bytes = build_minimal_pe32plus(code, exports={"seg_fn": 0})
                    with self.assertRaisesRegex(MaterializeError, f"segment='{seg_name}'"):
                        materialize_dropin_binary(pe_bytes, "seg_fn", [0, 0], os_profile="mantleos")

        # 2. Real GCC-compiled ELF64 object with inline FS/GS at end and base-1 fails closed
        if shutil.which("gcc"):
            c_tls_asm = r"""
#include <stdint.h>
uint64_t fs_end(void) {
    uint64_t v;
    __asm__ volatile("movq %%fs:0x1000, %0" : "=r"(v));
    return v;
}
uint64_t gs_neg1(void) {
    uint64_t v;
    __asm__ volatile("movq %%gs:-1, %0" : "=r"(v));
    return v;
}
"""
            elf_tls = _compile_linux_elf_obj(c_tls_asm, "O2")
            for entry, seg_name in (("fs_end", "fs"), ("gs_neg1", "gs")):
                with self.subTest(elf_dropin_seg=entry):
                    with self.assertRaisesRegex(MaterializeError, f"segment='{seg_name}'"):
                        materialize_dropin_binary(elf_tls, entry, [], fn_filter=[entry], os_profile="mantleos")

        # 3. Adjacent unprefixed instructions before and after a prefixed instruction have segment=None
        adj_code = (
            b"\x90"                                         # nop (unprefixed)
            + b"\x64\x48\x8b\x04\x25" + struct.pack("<i", 0x28)  # mov rax, fs:[0x28] (prefixed)
            + b"\x48\x83\xc0\x01"                           # add rax, 1 (unprefixed)
            + b"\xc3"                                       # ret (unprefixed)
        )
        adj_fn = lift_function_bytes("adj_fn", adj_code, 0, {}, {}, {})
        self.assertEqual(adj_fn.microops[0].kind, MicroopKind.NOP)
        self.assertIsNone(adj_fn.microops[0].segment)
        # mov rax, fs:[0x28] lowers to LOAD_IMM + LOAD_R; both carry segment="fs"
        self.assertEqual(adj_fn.microops[1].kind, MicroopKind.LOAD_IMM)
        self.assertEqual(adj_fn.microops[1].segment, "fs")
        self.assertEqual(adj_fn.microops[2].kind, MicroopKind.LOAD_R)
        self.assertEqual(adj_fn.microops[2].segment, "fs")
        # Subsequent unprefixed add rax, 1 and ret must have segment=None
        self.assertEqual(adj_fn.microops[3].kind, MicroopKind.ADD_R)
        self.assertEqual(adj_fn.microops[-1].kind, MicroopKind.RET)
        for trailing_mop in adj_fn.microops[3:]:
            self.assertIsNone(trailing_mop.segment, f"leaked segment provenance onto {trailing_mop!r}")

        # 4. Ordinary LOAD_IMM and ADD_R numeric constants in TLS ranges ARE ACCEPTED
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        interp = MicroopInterpreter()
        for imm_val in (
            FS_TLS_BASE - 1,
            FS_TLS_BASE,
            FS_TLS_BASE + 0x28,
            FS_TLS_BASE + TLS_REGION_SIZE - 1,
            FS_TLS_BASE + TLS_REGION_SIZE,
            GS_TLS_BASE,
            GS_TLS_BASE + 0x30,
            GS_TLS_BASE + TLS_REGION_SIZE,
        ):
            with self.subTest(imm_constant=hex(imm_val)):
                fn = MicroopFn(
                    name="imm_ok",
                    microops=[
                        Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(imm_val)]),
                        Microop(MicroopKind.ADD_R, [rax, Operand.imm(1)]),
                        Microop(MicroopKind.RET, []),
                    ],
                )
                crate = MicroopCrate(
                    name="imm_c",
                    target=Target.X86_64Linux,
                    modules=[MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))],
                )
                mantleos_elf = materialize_crate_to_elf64(crate, "imm_ok", [], os_profile="mantleos")
                self._assert_mantleos_elf_admit(mantleos_elf)
                self.assertEqual(
                    _run_materialized_native(crate, "imm_ok", []),
                    interp.run(crate, entry="imm_ok", args=[]),
                )

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for real drop-in ELF64/PE32+ global data tests")
    def test_mantleos_profile_dropin_with_globals_and_north_star_tables(self) -> None:
        """Real GCC-compiled Linux ELF64 and Windows PE32+ binaries with mutable .data globals
        and .rdata lookup tables (including Blockchain SHA-256 K-table and Inference INT8 weights)
        relocate cleanly into MANTLEOS_DATA_BASE (0x04100000), pass MantleOS elf_admit, and
        maintain exact oracle + Linux host parity."""
        c_src = r"""
#include <stdint.h>

static int64_t g_accum = 10;
static const int64_t k_lut[4] = { 3, 5, 7, 11 };

int64_t read_and_bump_table(int64_t idx, int64_t delta) {
    g_accum += delta;
    return g_accum + k_lut[idx & 3];
}

static const uint32_t SHA256_K[8] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u
};

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32 - n));
}

uint64_t sha256_k_step(uint64_t state, uint64_t word, uint64_t round_idx) {
    uint32_t e = (uint32_t)state;
    uint32_t h = (uint32_t)(state >> 32);
    uint32_t s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
    uint32_t k = SHA256_K[round_idx & 7];
    return (uint64_t)(h + s1 + (uint32_t)word + k);
}

static const int8_t QDOT_W[8] = { 3, -2, 5, -7, 11, -13, 17, -19 };

int64_t qdot_table(uint64_t x_pack, int64_t bias) {
    int64_t acc = bias;
    for (int i = 0; i < 8; i++) {
        int8_t x = (int8_t)((x_pack >> (i * 8)) & 0xFF);
        acc += (int64_t)QDOT_W[i] * (int64_t)x;
    }
    return acc > 0 ? acc : 0;
}
"""
        elf_obj = _compile_linux_elf_obj(c_src, "O2")
        pe_bin = _compile_win64_c_to_pe(c_src, "O2", pic=True)

        cases = (
            ("read_and_bump_table", [2, 25], 42),
            ("sha256_k_step", [0x510E527F9B05688C, 0x12345678, 3], None),
            ("qdot_table", [0x0102030405060708, 100], None),
        )
        for fmt_name, bin_bytes in (("elf64", elf_obj), ("pe32+", pe_bin)):
            _, default_crate = lift_dropin_binary(bin_bytes, module_name=f"def_{fmt_name}")
            _, reloc_crate = lift_dropin_binary(
                bin_bytes, module_name=f"os_{fmt_name}", data_base=MANTLEOS_DATA_BASE
            )
            self.assertEqual(reloc_crate.modules[0].data_segment.data_base, MANTLEOS_DATA_BASE)
            self.assertGreater(len(reloc_crate.modules[0].data_segment.data), 0)

            for entry, args, expected in cases:
                with self.subTest(fmt=fmt_name, entry=entry, args=args):
                    oracle = run_dropin_crate(default_crate, entry, args)
                    if expected is not None:
                        self.assertEqual(oracle, expected)
                    # Relocated crate matches default oracle in interpreter AND Linux native host
                    self.assertEqual(run_dropin_crate(reloc_crate, entry, args), oracle)
                    self.assertEqual(_run_materialized_native(reloc_crate, entry, args), oracle)
                    # Full drop-in pipeline with os_profile="mantleos" admits with data at MANTLEOS_DATA_BASE
                    mantleos_elf = materialize_dropin_binary(
                        bin_bytes, entry, args, os_profile="mantleos"
                    )
                    self._assert_mantleos_elf_admit(
                        mantleos_elf, expect_data_vaddr=MANTLEOS_DATA_BASE
                    )

    def test_shift_width_flags_parity_and_fail_closed(self) -> None:
        """3-operand SHL_R/SHR_R/SAR_R parity vs MicroopInterpreter across widths
        1/2/4/8, imm & CL counts, ZF/SF/CF/OF flags, count==0 flag preservation,
        virtual/high/byte-REX registers, and fail-closed validation."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rcx = Operand.reg(PhysReg(RegClass.GPR, 1))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))

        def _make_crate(name: str, mops: list[Microop]) -> MicroopCrate:
            return MicroopCrate(
                name=name,
                target=Target.X86_64Linux,
                modules=[MicroopModule(
                    name="m",
                    functions=[MicroopFn(name=name, microops=mops)],
                    data_segment=DataSegment(data=b""),
                )],
            )

        # 1. Value + ZF/CF/LT/PF parity across widths 1, 2, 4, 8 for imm & CL counts,
        #    including count==0 / count==32 / count==64 flag preservation.
        for kind in (MicroopKind.SHL_R, MicroopKind.SHR_R, MicroopKind.SAR_R):
            for width in (1, 2, 4, 8):
                # Test CL-variable shift with preceding CMP_R(rdx, 0) + flag-inert ADD_R
                # so prior flags must survive into the shift when (CL & mask) == 0.
                # Args: rdi=val, rsi=cnt_in_cl, rdx=prior_a (compared against 0).
                rdx = Operand.reg(PhysReg(RegClass.GPR, 2))
                for cc_name, cc in (("eq", CC_EQ), ("ult", CC_ULT), ("lt", CC_LT), ("p", CC_P), ("np", CC_NP)):
                    mops = [
                        Microop(MicroopKind.MOV_R, [rax, rdi]),
                        Microop(MicroopKind.MOV_R, [rcx, rsi]),
                        Microop(MicroopKind.CMP_R, [rdx, Operand.imm(0), Operand.imm(64)]),
                        Microop(MicroopKind.ADD_R, [r8, Operand.imm(1)]),  # flag-inert before CL shift
                        Microop(kind, [rax, rcx, Operand.imm(width)]),
                        Microop(MicroopKind.BR_IF, [Operand.label(8), Operand.cond(cc)]),
                        Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(10)]),
                        Microop(MicroopKind.RET, []),
                        Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(20)]),
                        Microop(MicroopKind.RET, []),
                    ]
                    crate = _make_crate(f"sh_{kind.name}_{width}_{cc_name}", mops)
                    # Test counts where flags are architecturally defined:
                    # 0 (preserves prior CMP), 1 (defines ZF/SF/CF/OF/PF),
                    # 2 (defines ZF/SF/CF/PF; skip CC_LT for cnt>1 since OF is x86-undefined),
                    # 32 (eff 0 for width 1/2/4; eff 32 for width 8),
                    # 64 (eff 0 for all widths).
                    cnts = (0, 1, 32, 64) if cc == CC_LT else (0, 1, 2, 32, 64)
                    vals = (
                        0,
                        1,
                        3,
                        6,
                        0x80,
                        0xFF,
                        0x8000,
                        0x80000001,
                        0xDEADBEEF00000003,
                        0x8000000000000001,
                    )
                    for val in vals:
                        for cnt in cnts:
                            # Skip CF check when eff_cnt > bits (undefined on x86 for 8/16-bit)
                            eff = cnt & (0x3F if width == 8 else 0x1F)
                            if cc == CC_ULT and eff > width * 8:
                                continue
                            # Skip CC_LT when eff_cnt > 1 (OF undefined on x86)
                            if cc == CC_LT and eff > 1:
                                continue
                            # Skip CC_P/CC_NP on count==0 after CMP_R since CMP_R does not model PF
                            if cc in (CC_P, CC_NP) and eff == 0:
                                continue
                            for prior in (0, 1):
                                with self.subTest(
                                    kind=kind.name, width=width, cc=cc_name,
                                    val=hex(val), cnt=cnt, prior=prior,
                                ):
                                    oracle = run_dropin_crate(crate, crate.name, [val, cnt, prior])
                                    native = _run_materialized_native(crate, crate.name, [val, cnt, prior])
                                    self.assertEqual(native, oracle)

        # 1b. Immediate-count JP/JNP (CC_P/CC_NP) parity differentials across SHL/SHR/SAR,
        #     widths 1/2/4/8, odd/even low-byte parity results, plus Codex's exact repro
        #     (LOAD_IMM RAX=1; SHR_R [RAX, imm1, imm8]; BR_IF CC_P -> 20) and count==0
        #     PF preservation (prior shift sets PF=1/0, followed by count==0 shift).
        codex_repro = _make_crate("codex_shift_pf_repro", [
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(1)]),
            Microop(MicroopKind.SHR_R, [rax, Operand.imm(1), Operand.imm(8)]),
            Microop(MicroopKind.BR_IF, [Operand.label(5), Operand.cond(CC_P)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(10)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(20)]),
            Microop(MicroopKind.RET, []),
        ])
        self.assertEqual(run_dropin_crate(codex_repro, "codex_shift_pf_repro", []), 20)
        self.assertEqual(_run_materialized_native(codex_repro, "codex_shift_pf_repro", []), 20)

        for kind in (MicroopKind.SHL_R, MicroopKind.SHR_R, MicroopKind.SAR_R):
            for width in (1, 2, 4, 8):
                for cc_name, cc in (("p", CC_P), ("np", CC_NP)):
                    # Immediate non-zero count (imm=1) with odd & even low-byte parity results
                    imm_crate = _make_crate(f"imm_pf_{kind.name}_{width}_{cc_name}", [
                        Microop(MicroopKind.MOV_R, [rax, rdi]),
                        Microop(kind, [rax, Operand.imm(1), Operand.imm(width)]),
                        Microop(MicroopKind.BR_IF, [Operand.label(5), Operand.cond(cc)]),
                        Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(10)]),
                        Microop(MicroopKind.RET, []),
                        Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(20)]),
                        Microop(MicroopKind.RET, []),
                    ])
                    for val in (0, 1, 2, 3, 6, 7, 0x80, 0xFF, 0x101, 0x103):
                        with self.subTest(imm_pf=kind.name, width=width, cc=cc_name, val=hex(val)):
                            oracle = run_dropin_crate(imm_crate, imm_crate.name, [val])
                            native = _run_materialized_native(imm_crate, imm_crate.name, [val])
                            self.assertEqual(native, oracle)

                    # Count==0 (imm=0 and masked imm=32/64) must preserve prior shift's PF
                    zero_cnt = 64 if width == 8 else 32
                    pres_crate = _make_crate(f"pres_pf_{kind.name}_{width}_{cc_name}", [
                        Microop(MicroopKind.MOV_R, [rax, rdi]),
                        Microop(MicroopKind.SHR_R, [rax, Operand.imm(1), Operand.imm(8)]),  # sets PF (0->even, 1->odd)
                        Microop(kind, [rsi, Operand.imm(zero_cnt), Operand.imm(width)]),    # eff_cnt==0 -> preserve PF
                        Microop(MicroopKind.BR_IF, [Operand.label(6), Operand.cond(cc)]),
                        Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(10)]),
                        Microop(MicroopKind.RET, []),
                        Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(20)]),
                        Microop(MicroopKind.RET, []),
                    ])
                    # rdi=2 -> 2>>1=1 (odd parity, PF=0); rdi=6 -> 6>>1=3 (even parity, PF=1)
                    for seed in (2, 6):
                        with self.subTest(pres_pf=kind.name, width=width, cc=cc_name, seed=seed):
                            oracle = run_dropin_crate(pres_crate, pres_crate.name, [seed, 0xAA])
                            native = _run_materialized_native(pres_crate, pres_crate.name, [seed, 0xAA])
                            self.assertEqual(native, oracle)

        # 2. Value parity for width=1 on SIL/DIL (hd=6/7, requires REX to avoid DH/BH!),
        #    width=4 zero-extension at count==0 / CL==32, virtual GPR g16, and dst==RCX.
        value_cases = [
            ("byte_dil_imm", [
                Microop(MicroopKind.SHL_R, [rdi, Operand.imm(1), Operand.imm(1)]),
                Microop(MicroopKind.MOV_R, [rax, rdi]),
                Microop(MicroopKind.RET, []),
            ], [0x1122334455667781]),
            ("byte_sil_cl", [
                Microop(MicroopKind.LOAD_IMM, [rcx, Operand.imm(2)]),
                Microop(MicroopKind.SHR_R, [rsi, rcx, Operand.imm(1)]),
                Microop(MicroopKind.MOV_R, [rax, rsi]),
                Microop(MicroopKind.RET, []),
            ], [0, 0xAABBCCDD112233FC]),
            ("dword_zext_imm0", [
                Microop(MicroopKind.SHR_R, [rdi, Operand.imm(0), Operand.imm(4)]),
                Microop(MicroopKind.MOV_R, [rax, rdi]),
                Microop(MicroopKind.RET, []),
            ], [0xDEADBEEF12345678]),
            ("dword_zext_cl32", [
                Microop(MicroopKind.LOAD_IMM, [rcx, Operand.imm(32)]),
                Microop(MicroopKind.SHL_R, [rdi, rcx, Operand.imm(4)]),
                Microop(MicroopKind.MOV_R, [rax, rdi]),
                Microop(MicroopKind.RET, []),
            ], [0xDEADBEEF12345678]),
            ("vreg_g16_sar", [
                Microop(MicroopKind.MOV_R, [g16, rdi]),
                Microop(MicroopKind.SAR_R, [g16, Operand.imm(3), Operand.imm(4)]),
                Microop(MicroopKind.MOV_R, [rax, g16]),
                Microop(MicroopKind.RET, []),
            ], [0x0000000080000010]),
            ("dst_rcx_cl", [
                Microop(MicroopKind.MOV_R, [rcx, rdi]),
                Microop(MicroopKind.SHL_R, [rcx, rcx, Operand.imm(8)]),
                Microop(MicroopKind.MOV_R, [rax, rcx]),
                Microop(MicroopKind.RET, []),
            ], [0x0000000000000003]),
        ]
        for cname, mops, args in value_cases:
            with self.subTest(case=cname):
                crate = _make_crate(cname, mops)
                oracle = run_dropin_crate(crate, cname, args)
                native = _run_materialized_native(crate, cname, args)
                self.assertEqual(native, oracle)

        # 3. Fail-closed validation in both MicroopInterpreter and native_materialize.
        bad_cases = [
            ("too_few", [Microop(MicroopKind.SHR_R, [rax]), Microop(MicroopKind.RET, [])], "expects 2 or 3 operands"),
            ("too_many", [Microop(MicroopKind.SHL_R, [rax, Operand.imm(1), Operand.imm(4), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "expects 2 or 3 operands"),
            ("bad_width_0", [Microop(MicroopKind.SHR_R, [rax, Operand.imm(1), Operand.imm(0)]), Microop(MicroopKind.RET, [])], "unsupported SHR_R width"),
            ("bad_width_3", [Microop(MicroopKind.SAR_R, [rax, Operand.imm(1), Operand.imm(3)]), Microop(MicroopKind.RET, [])], "unsupported SAR_R width"),
            ("bad_width_16", [Microop(MicroopKind.SHL_R, [rax, Operand.imm(1), Operand.imm(16)]), Microop(MicroopKind.RET, [])], "unsupported SHL_R width"),
            ("bad_width_tag", [Microop(MicroopKind.SHR_R, [rax, Operand.imm(1), rax]), Microop(MicroopKind.RET, [])], "width operand must be imm"),
        ]
        for bname, mops, msg in bad_cases:
            with self.subTest(bad=bname):
                crate = _make_crate(bname, mops)
                with self.assertRaisesRegex(MaterializeError, msg):
                    materialize_crate_to_elf64(crate, bname)
                with self.assertRaisesRegex(Exception, msg):
                    run_dropin_crate(crate, bname, [1])
        # Non-RCX register counts are supported.
        non_rcx_crate = _make_crate("non_rcx_shift", [
            Microop(MicroopKind.SHR_R, [rax, rsi, Operand.imm(4)]),
            Microop(MicroopKind.RET, []),
        ])
        self.assertEqual(
            _run_materialized_native(non_rcx_crate, "non_rcx_shift", [0, 0]),
            run_dropin_crate(non_rcx_crate, "non_rcx_shift", [0, 0]),
        )

    def test_scalar_f64_sse2_parity_nan_signed_zero_conversions_and_fail_closed(self) -> None:
        """All 8 scalar f64 microops (FADD, FSUB, FMUL, FDIV, FMOV, FCMP, FCVT_I2F, FCVT_F2I)
        match MicroopInterpreter on native x86-64 across XMM0..XMM15, GPR0..15 + virtual GPRs,
        IEEE-754 signed zero & div-by-zero, NaN/ordered CC_P/CC_NP, live-flag preservation,
        conversion boundaries, and fail-closed malformed operands."""
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdx = Operand.reg(PhysReg(RegClass.GPR, 2))
        rcx = Operand.reg(PhysReg(RegClass.GPR, 1))
        r12 = Operand.reg(PhysReg(RegClass.GPR, 12))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))
        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm1 = Operand.reg(PhysReg(RegClass.XMM, 1))
        xmm2 = Operand.reg(PhysReg(RegClass.XMM, 2))
        xmm8 = Operand.reg(PhysReg(RegClass.XMM, 8))
        xmm15 = Operand.reg(PhysReg(RegClass.XMM, 15))
        xmm16 = Operand.reg(PhysReg(RegClass.XMM, 16))

        def _make_crate(name: str, mops: list[Microop]) -> MicroopCrate:
            return MicroopCrate(
                name=name,
                target=Target.X86_64Linux,
                modules=[MicroopModule(
                    name="m",
                    functions=[MicroopFn(name=name, microops=mops)],
                    data_segment=DataSegment(data=b""),
                )],
            )

        # 1. Arithmetic (FADD/FSUB/FMUL/FDIV/FMOV) + FCVT_I2F/FCVT_F2I across low/high XMM & virtual GPRs
        #    Computes trunc(((a + b) * (c - b)) / d) using XMM0, XMM8, XMM15, g16, g17, R12.
        arith_crate = _make_crate("f64_arith_vreg", [
            Microop(MicroopKind.MOV_R, [g16, rdi]),
            Microop(MicroopKind.MOV_R, [r12, rsi]),
            Microop(MicroopKind.FCVT_I2F, [xmm0, g16]),     # xmm0 = a
            Microop(MicroopKind.FCVT_I2F, [xmm8, r12]),     # xmm8 = b
            Microop(MicroopKind.FCVT_I2F, [xmm15, rdx]),    # xmm15 = c
            Microop(MicroopKind.FMOV, [xmm1, xmm0]),        # xmm1 = a
            Microop(MicroopKind.FADD, [xmm1, xmm8]),        # xmm1 = a + b
            Microop(MicroopKind.FSUB, [xmm15, xmm8]),       # xmm15 = c - b
            Microop(MicroopKind.FMUL, [xmm1, xmm15]),       # xmm1 = (a + b) * (c - b)
            Microop(MicroopKind.FCVT_I2F, [xmm2, rcx]),     # xmm2 = d
            Microop(MicroopKind.FDIV, [xmm1, xmm2]),        # xmm1 = ((a+b)*(c-b))/d
            Microop(MicroopKind.FCVT_F2I, [g17, xmm1]),
            Microop(MicroopKind.MOV_R, [rax, g17]),
            Microop(MicroopKind.RET, []),
        ])
        for args in (
            [10, 3, 20, 4],
            [-15, 4, 2, 3],
            [7, 0, 1, 2],
            [-7, 0, 1, 2],
            [1, 0, 1, 0],     # +inf -> indefinite
            [-1, 0, 1, 0],    # -inf -> indefinite
            [0, 0, 0, 0],     # 0/0 -> NaN -> indefinite
            [-(1 << 63), 0, 1, 1],
            [(1 << 63) - 1024, 0, 1, 1],
            [1 << 62, 1 << 62, 1, 1],  # +2^63 -> indefinite
        ):
            with self.subTest(arith_args=args):
                oracle = run_dropin_crate(arith_crate, "f64_arith_vreg", args)
                native = _run_materialized_native(arith_crate, "f64_arith_vreg", args)
                self.assertEqual(native, oracle)

        # 2. Signed-zero parity:
        #    a) -0.0 == +0.0 under FCMP (CC_EQ=1, CC_P=0)
        #    b) 1.0 / (-0.0) = -inf < 0.0 vs 1.0 / (+0.0) = +inf > 0.0 under FCMP (CC_ULT)
        sz_crate = _make_crate("f64_signed_zero", [
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(0)]),
            Microop(MicroopKind.FCVT_I2F, [xmm0, rax]),     # xmm0 = +0.0
            Microop(MicroopKind.FCVT_I2F, [xmm1, rdi]),     # xmm1 = denom_sign (+1 or -1)
            Microop(MicroopKind.FMOV, [xmm8, xmm0]),        # xmm8 = +0.0
            Microop(MicroopKind.FDIV, [xmm8, xmm1]),        # xmm8 = +0.0 or -0.0
            Microop(MicroopKind.FCVT_I2F, [xmm2, rsi]),     # xmm2 = num (+1 or -1)
            Microop(MicroopKind.FDIV, [xmm2, xmm8]),        # xmm2 = num / (+/-0.0) = +/-inf
            Microop(MicroopKind.FCMP, [xmm2, xmm0]),        # compare +/-inf vs 0.0
            Microop(MicroopKind.BR_IF, [Operand.label(11), Operand.cond(CC_ULT)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(100)]),  # +inf
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(200)]),  # -inf
            Microop(MicroopKind.RET, []),
        ])
        for denom_sign, num, expected in ((1, 1, 100), (-1, 1, 200), (1, -1, 200), (-1, -1, 100)):
            with self.subTest(denom_sign=denom_sign, num=num):
                oracle = run_dropin_crate(sz_crate, "f64_signed_zero", [denom_sign, num])
                native = _run_materialized_native(sz_crate, "f64_signed_zero", [denom_sign, num])
                self.assertEqual(oracle, expected)
                self.assertEqual(native, oracle)

        # 3. FCMP ordered & unordered (NaN) parity across all 8 UCOMISD-defined condition codes
        #    (CC_EQ, CC_NE, CC_UGT, CC_ULT, CC_UGE, CC_ULE, CC_P, CC_NP).
        #    Args: (a_num, a_den, b_num, b_den) so (0, 0) produces NaN!
        from ubeloer_primitives.self_compiler.mom.microop import CC_UGT, CC_UGE, CC_ULE
        for cc_name, cc in (
            ("eq", CC_EQ),
            ("ne", CC_NE),
            ("ugt", CC_UGT),
            ("ult", CC_ULT),
            ("uge", CC_UGE),
            ("ule", CC_ULE),
            ("p", CC_P),
            ("np", CC_NP),
        ):
            fcmp_crate = _make_crate(f"fcmp_{cc_name}", [
                Microop(MicroopKind.FCVT_I2F, [xmm0, rdi]),
                Microop(MicroopKind.FCVT_I2F, [xmm1, rsi]),
                Microop(MicroopKind.FDIV, [xmm0, xmm1]),    # a = a_num / a_den
                Microop(MicroopKind.FCVT_I2F, [xmm8, rdx]),
                Microop(MicroopKind.FCVT_I2F, [xmm15, rcx]),
                Microop(MicroopKind.FDIV, [xmm8, xmm15]),   # b = b_num / b_den
                Microop(MicroopKind.CMP_R, [rdi, Operand.imm(0), Operand.imm(64)]),  # stale flags killed by FCMP
                Microop(MicroopKind.FCMP, [xmm0, xmm8]),
                Microop(MicroopKind.BR_IF, [Operand.label(11), Operand.cond(cc)]),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(10)]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(20)]),
                Microop(MicroopKind.RET, []),
            ])
            for args in (
                [1, 1, 2, 1],     # 1.0 < 2.0
                [2, 1, 2, 1],     # 2.0 == 2.0
                [3, 1, 2, 1],     # 3.0 > 2.0
                [0, -1, 0, 1],    # -0.0 == +0.0
                [0, 0, 1, 1],     # NaN vs 1.0
                [1, 1, 0, 0],     # 1.0 vs NaN
                [0, 0, 0, 0],     # NaN vs NaN
                [1, 0, -1, 0],    # +inf > -inf
            ):
                with self.subTest(cc=cc_name, args=args):
                    oracle = run_dropin_crate(fcmp_crate, f"fcmp_{cc_name}", args)
                    native = _run_materialized_native(fcmp_crate, f"fcmp_{cc_name}", args)
                    self.assertEqual(native, oracle)

        # 4. Live-flag preservation across all 7 flag-inert float ops (CMP_R -> float ops -> BR_IF)
        #    and FCMP flags surviving an intervening flag-inert ADD_R + FMUL!
        live_crate = _make_crate("f64_live_flags", [
            Microop(MicroopKind.CMP_R, [rdi, Operand.imm(5), Operand.imm(64)]),
            Microop(MicroopKind.FCVT_I2F, [xmm0, rdi]),
            Microop(MicroopKind.FCVT_I2F, [xmm1, rsi]),
            Microop(MicroopKind.FMOV, [xmm8, xmm0]),
            Microop(MicroopKind.FADD, [xmm8, xmm1]),
            Microop(MicroopKind.FSUB, [xmm8, xmm1]),
            Microop(MicroopKind.FMUL, [xmm8, xmm1]),
            Microop(MicroopKind.FDIV, [xmm8, xmm1]),
            Microop(MicroopKind.FCVT_F2I, [r12, xmm8]),
            Microop(MicroopKind.BR_IF, [Operand.label(12), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(11)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(22)]),
            Microop(MicroopKind.RET, []),
        ])
        for arg, expected in ((5, 22), (6, 11)):
            with self.subTest(live_arg=arg):
                oracle = run_dropin_crate(live_crate, "f64_live_flags", [arg, 2])
                native = _run_materialized_native(live_crate, "f64_live_flags", [arg, 2])
                self.assertEqual(oracle, expected)
                self.assertEqual(native, oracle)

        # 5. Fail-closed malformed operands for all 8 float ops
        bad_float_cases = [
            ("fadd_arity1", [Microop(MicroopKind.FADD, [xmm0]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
            ("fsub_arity3", [Microop(MicroopKind.FSUB, [xmm0, xmm1, xmm2]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
            ("fmul_gpr", [Microop(MicroopKind.FMUL, [rax, xmm1]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("fdiv_imm", [Microop(MicroopKind.FDIV, [xmm0, Operand.imm(1)]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("fmov_xmm16", [Microop(MicroopKind.FMOV, [xmm16, xmm0]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
            ("fcmp_gpr", [Microop(MicroopKind.FCMP, [xmm0, rax]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("i2f_arity1", [Microop(MicroopKind.FCVT_I2F, [xmm0]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
            ("i2f_bad_dst", [Microop(MicroopKind.FCVT_I2F, [rax, rdi]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("i2f_bad_src", [Microop(MicroopKind.FCVT_I2F, [xmm0, xmm1]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
            ("f2i_arity3", [Microop(MicroopKind.FCVT_F2I, [rax, xmm0, xmm1]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
            ("f2i_bad_dst", [Microop(MicroopKind.FCVT_F2I, [xmm0, xmm1]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
            ("f2i_bad_src", [Microop(MicroopKind.FCVT_F2I, [rax, rdi]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("f2i_xmm16", [Microop(MicroopKind.FCVT_F2I, [rax, xmm16]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
        ]
        for bname, mops, regex in bad_float_cases:
            with self.subTest(bad=bname):
                crate = _make_crate(bname, mops)
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, bname)

    def test_movq_xmm_gpr_native_differential_and_fail_closed(self) -> None:
        """Native MOVQ_TO_XMM / MOVQ_FROM_XMM (66 REX.W 0F 6E/7E) match MicroopInterpreter
        bit-for-bit across IEEE-754 edge bit patterns, low/extended/virtual GPRs (0..19),
        XMM0..15, live-flag preservation, and fail-closed malformed operands."""
        from ubeloer_primitives.self_compiler.mom.dropin_runner import run_dropin_crate
        from ubeloer_primitives.self_compiler.mom.microop import CC_EQ

        def _make_crate(name: str, mops: list[Microop]) -> MicroopCrate:
            return MicroopCrate(
                name=name,
                target=Target.X86_64Linux,
                modules=[
                    MicroopModule(
                        name=name,
                        functions=[MicroopFn(name=name, microops=mops)],
                        data_segment=DataSegment(data=b""),
                    )
                ],
            )

        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        r8 = Operand.reg(PhysReg(RegClass.GPR, 8))
        r12 = Operand.reg(PhysReg(RegClass.GPR, 12))
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g19 = Operand.reg(PhysReg(RegClass.GPR, 19))
        gpr_neg = Operand.reg(PhysReg(RegClass.GPR, -1))
        gpr21 = Operand.reg(PhysReg(RegClass.GPR, 21))
        stk0 = Operand.reg(PhysReg(RegClass.STACK, 0))
        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm8 = Operand.reg(PhysReg(RegClass.XMM, 8))
        xmm15 = Operand.reg(PhysReg(RegClass.XMM, 15))
        xmm_neg = Operand.reg(PhysReg(RegClass.XMM, -1))
        xmm16 = Operand.reg(PhysReg(RegClass.XMM, 16))

        # 1. Exact bit-pattern round-trip across low, extended, and virtual GPR16/GPR19
        rt_crate = _make_crate("movq_roundtrip", [
            Microop(MicroopKind.MOV_R, [g16, rdi]),
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm15, g16]),
            Microop(MicroopKind.MOVQ_FROM_XMM, [r12, xmm15]),
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm8, r12]),
            Microop(MicroopKind.MOVQ_FROM_XMM, [r8, xmm8]),
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, r8]),
            Microop(MicroopKind.MOVQ_FROM_XMM, [g19, xmm0]),
            Microop(MicroopKind.MOV_R, [rax, g19]),
            Microop(MicroopKind.RET, []),
        ])
        patterns = [
            ("pos_zero", 0x0000000000000000),
            ("neg_zero", 0x8000000000000000),
            ("pos_inf", 0x7FF0000000000000),
            ("neg_inf", 0xFFF0000000000000),
            ("pos_qnan", 0x7FF8000000000001),
            ("neg_qnan", 0xFFF8000012345678),
            ("snan", 0x7FF0000000000001),
            ("pos_subnormal", 0x0000000000000001),
            ("neg_subnormal", 0x8000000000000001),
            ("one_point_five", 0x3FF8000000000000),
        ]
        for label, bits in patterns:
            signed_in = struct.unpack("<q", struct.pack("<Q", bits))[0]
            with self.subTest(pattern=label):
                oracle = run_dropin_crate(rt_crate, "movq_roundtrip", [signed_in])
                native = _run_materialized_native(rt_crate, "movq_roundtrip", [signed_in])
                self.assertEqual(oracle & 0xFFFFFFFFFFFFFFFF, bits)
                self.assertEqual(native & 0xFFFFFFFFFFFFFFFF, bits)
                self.assertEqual(native, oracle)

        # 2. Arithmetic interop: raw f64 bits in GPR -> MOVQ_TO_XMM -> FMUL/FADD -> MOVQ_FROM_XMM
        arith_crate = _make_crate("movq_arith", [
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, rdi]),
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm8, rsi]),
            Microop(MicroopKind.FMUL, [xmm0, xmm8]),
            Microop(MicroopKind.FADD, [xmm0, xmm8]),
            Microop(MicroopKind.MOVQ_FROM_XMM, [rax, xmm0]),
            Microop(MicroopKind.RET, []),
        ])
        for a, b in ((1.5, 2.5), (-3.25, 4.0), (-0.0, 1.0), (1e-308, 0.5)):
            a_i = struct.unpack("<q", struct.pack("<d", a))[0]
            b_i = struct.unpack("<q", struct.pack("<d", b))[0]
            with self.subTest(arith=(a, b)):
                oracle = run_dropin_crate(arith_crate, "movq_arith", [a_i, b_i])
                native = _run_materialized_native(arith_crate, "movq_arith", [a_i, b_i])
                self.assertEqual(native, oracle)

        # 3. Live-flag preservation across MOVQ_TO_XMM / MOVQ_FROM_XMM (including virtual GPR16)
        flag_crate = _make_crate("movq_live_flags", [
            Microop(MicroopKind.MOV_R, [g16, rsi]),
            Microop(MicroopKind.CMP_R, [rdi, Operand.imm(9), Operand.imm(64)]),
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm15, g16]),
            Microop(MicroopKind.MOVQ_FROM_XMM, [g19, xmm15]),
            Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(11)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(22)]),
            Microop(MicroopKind.RET, []),
        ])
        for arg, expected in ((9, 22), (10, 11)):
            with self.subTest(live_flag_arg=arg):
                oracle = run_dropin_crate(flag_crate, "movq_live_flags", [arg, 0x3FF8000000000000])
                native = _run_materialized_native(flag_crate, "movq_live_flags", [arg, 0x3FF8000000000000])
                self.assertEqual(oracle, expected)
                self.assertEqual(native, oracle)

        # 4. Fail-closed malformed operands for MOVQ_TO_XMM / MOVQ_FROM_XMM
        bad_cases = [
            ("to_arity1", [Microop(MicroopKind.MOVQ_TO_XMM, [xmm0]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
            ("to_arity3", [Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, rax, rdi]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
            ("to_bad_dst_gpr", [Microop(MicroopKind.MOVQ_TO_XMM, [rax, rdi]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("to_bad_src_xmm", [Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, xmm8]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
            ("to_bad_src_stk", [Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, stk0]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
            ("to_bad_src_imm", [Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, Operand.imm(1)]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
            ("to_bad_src_mem", [Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, Operand.mem(PhysReg(RegClass.GPR, 0), 0)]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
            ("to_xmm_neg", [Microop(MicroopKind.MOVQ_TO_XMM, [xmm_neg, rax]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
            ("to_xmm16", [Microop(MicroopKind.MOVQ_TO_XMM, [xmm16, rax]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
            ("to_gpr_neg", [Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, gpr_neg]), Microop(MicroopKind.RET, [])], "GPR index out of range"),
            ("to_gpr21", [Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, gpr21]), Microop(MicroopKind.RET, [])], "GPR index out of range"),
            ("from_arity1", [Microop(MicroopKind.MOVQ_FROM_XMM, [rax]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
            ("from_arity3", [Microop(MicroopKind.MOVQ_FROM_XMM, [rax, xmm0, xmm8]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
            ("from_bad_dst_xmm", [Microop(MicroopKind.MOVQ_FROM_XMM, [xmm0, xmm8]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
            ("from_bad_dst_stk", [Microop(MicroopKind.MOVQ_FROM_XMM, [stk0, xmm0]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
            ("from_bad_src_gpr", [Microop(MicroopKind.MOVQ_FROM_XMM, [rax, rdi]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("from_bad_src_imm", [Microop(MicroopKind.MOVQ_FROM_XMM, [rax, Operand.imm(1)]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("from_bad_dst_mem", [Microop(MicroopKind.MOVQ_FROM_XMM, [Operand.mem(PhysReg(RegClass.GPR, 0), 0), xmm0]), Microop(MicroopKind.RET, [])], "Expected GPR operand"),
            ("from_gpr_neg", [Microop(MicroopKind.MOVQ_FROM_XMM, [gpr_neg, xmm0]), Microop(MicroopKind.RET, [])], "GPR index out of range"),
            ("from_gpr21", [Microop(MicroopKind.MOVQ_FROM_XMM, [gpr21, xmm0]), Microop(MicroopKind.RET, [])], "GPR index out of range"),
            ("from_xmm_neg", [Microop(MicroopKind.MOVQ_FROM_XMM, [rax, xmm_neg]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
            ("from_xmm16", [Microop(MicroopKind.MOVQ_FROM_XMM, [rax, xmm16]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
        ]
        for bname, mops, regex in bad_cases:
            with self.subTest(bad=bname):
                crate = _make_crate(bname, mops)
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, bname)

    def test_fsqrt_native_differential_and_fail_closed(self) -> None:
        """Native FSQRT (SQRTSD: F2 [REX.RB] 0F 51 /r) matches MicroopInterpreter across
        dst==src and dst!=src, XMM0 and extended XMM8..15, finite/subnormal/+/-0/+inf bitwise,
        negative/-inf/NaN by NaN classification, RFLAGS preservation, and fail-closed negatives."""
        import math
        from ubeloer_primitives.self_compiler.mom.dropin_runner import run_dropin_crate
        from ubeloer_primitives.self_compiler.mom.microop import CC_EQ

        def _make_crate(name: str, mops: list[Microop]) -> MicroopCrate:
            return MicroopCrate(
                name=name,
                target=Target.X86_64Linux,
                modules=[
                    MicroopModule(
                        name=name,
                        functions=[MicroopFn(name=name, microops=mops)],
                        data_segment=DataSegment(data=b""),
                    )
                ],
            )

        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        stk0 = Operand.reg(PhysReg(RegClass.STACK, 0))
        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm8 = Operand.reg(PhysReg(RegClass.XMM, 8))
        xmm15 = Operand.reg(PhysReg(RegClass.XMM, 15))
        xmm_neg = Operand.reg(PhysReg(RegClass.XMM, -1))
        xmm16 = Operand.reg(PhysReg(RegClass.XMM, 16))

        same_crate = _make_crate("fsqrt_same", [
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, rdi]),
            Microop(MicroopKind.FSQRT, [xmm0, xmm0]),
            Microop(MicroopKind.MOVQ_FROM_XMM, [rax, xmm0]),
            Microop(MicroopKind.RET, []),
        ])
        diff_crate = _make_crate("fsqrt_diff", [
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm8, rdi]),
            Microop(MicroopKind.FSQRT, [xmm15, xmm8]),
            Microop(MicroopKind.MOVQ_FROM_XMM, [rax, xmm15]),
            Microop(MicroopKind.RET, []),
        ])

        def _f64_bits(v: float) -> int:
            return struct.unpack("<Q", struct.pack("<d", v))[0]

        # 1. Bitwise-exact finite, subnormal, +0.0, -0.0, and +inf
        exact_cases = [
            ("quarter", _f64_bits(0.25)),
            ("two", _f64_bits(2.0)),
            ("nine", _f64_bits(9.0)),
            ("169", _f64_bits(169.0)),
            ("min_subnormal", 0x0000000000000001),
            ("pos_zero", 0x0000000000000000),
            ("neg_zero", 0x8000000000000000),
            ("pos_inf", 0x7FF0000000000000),
            ("pos_snan_quieted", 0x7FF0000000000001),
            ("neg_snan_quieted", 0xFFF0000012345678),
            ("pos_qnan_preserved", 0x7FF8000000000001),
        ]
        for label, bits in exact_cases:
            s_in = struct.unpack("<q", struct.pack("<Q", bits))[0]
            for fn_name, crate in (("fsqrt_same", same_crate), ("fsqrt_diff", diff_crate)):
                with self.subTest(mode=fn_name, case=label):
                    oracle = run_dropin_crate(crate, fn_name, [s_in])
                    native = _run_materialized_native(crate, fn_name, [s_in])
                    self.assertEqual(native & 0xFFFFFFFFFFFFFFFF, oracle & 0xFFFFFFFFFFFFFFFF)
                    if label == "pos_snan_quieted":
                        self.assertEqual(native & 0xFFFFFFFFFFFFFFFF, 0x7FF8000000000001)
                    elif label == "neg_snan_quieted":
                        self.assertEqual(native & 0xFFFFFFFFFFFFFFFF, 0xFFF8000012345678)

        # 2. NaN-producing cases compared by NaN classification (not payload identity)
        nan_cases = [
            ("neg_one", _f64_bits(-1.0)),
            ("neg_sixteen", _f64_bits(-16.0)),
            ("neg_inf", 0xFFF0000000000000),
            ("qnan", 0x7FF8000000000001),
            ("snan", 0x7FF0000000000001),
        ]
        for label, bits in nan_cases:
            s_in = struct.unpack("<q", struct.pack("<Q", bits))[0]
            for fn_name, crate in (("fsqrt_same", same_crate), ("fsqrt_diff", diff_crate)):
                with self.subTest(mode=fn_name, nan_case=label):
                    oracle = run_dropin_crate(crate, fn_name, [s_in]) & 0xFFFFFFFFFFFFFFFF
                    native = _run_materialized_native(crate, fn_name, [s_in]) & 0xFFFFFFFFFFFFFFFF
                    self.assertTrue(math.isnan(struct.unpack("<d", struct.pack("<Q", oracle))[0]))
                    self.assertTrue(math.isnan(struct.unpack("<d", struct.pack("<Q", native))[0]))

        # 3. Live-RFLAGS preservation across FSQRT (MXCSR exception state not modeled)
        flag_crate = _make_crate("fsqrt_live_flags", [
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm8, rsi]),
            Microop(MicroopKind.CMP_R, [rdi, Operand.imm(9), Operand.imm(64)]),
            Microop(MicroopKind.FSQRT, [xmm15, xmm8]),
            Microop(MicroopKind.BR_IF, [Operand.label(6), Operand.cond(CC_EQ)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(11)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(22)]),
            Microop(MicroopKind.RET, []),
        ])
        nine_bits = struct.unpack("<q", struct.pack("<d", 9.0))[0]
        for arg, expected in ((9, 22), (10, 11)):
            with self.subTest(live_flag_arg=arg):
                oracle = run_dropin_crate(flag_crate, "fsqrt_live_flags", [arg, nine_bits])
                native = _run_materialized_native(flag_crate, "fsqrt_live_flags", [arg, nine_bits])
                self.assertEqual(oracle, expected)
                self.assertEqual(native, oracle)

        # 4. Fail-closed malformed operands for FSQRT
        bad_fsqrt = [
            ("fsqrt_arity0", [Microop(MicroopKind.FSQRT, []), Microop(MicroopKind.RET, [])], "expects 2 operands"),
            ("fsqrt_arity1", [Microop(MicroopKind.FSQRT, [xmm0]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
            ("fsqrt_arity3", [Microop(MicroopKind.FSQRT, [xmm0, xmm8, xmm15]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
            ("fsqrt_dst_gpr", [Microop(MicroopKind.FSQRT, [rax, xmm0]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("fsqrt_src_gpr", [Microop(MicroopKind.FSQRT, [xmm0, rax]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("fsqrt_dst_stk", [Microop(MicroopKind.FSQRT, [stk0, xmm0]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("fsqrt_src_imm", [Microop(MicroopKind.FSQRT, [xmm0, Operand.imm(4)]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("fsqrt_src_mem", [Microop(MicroopKind.FSQRT, [xmm0, Operand.mem(PhysReg(RegClass.GPR, 0), 0)]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
            ("fsqrt_dst_neg", [Microop(MicroopKind.FSQRT, [xmm_neg, xmm0]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
            ("fsqrt_dst_16", [Microop(MicroopKind.FSQRT, [xmm16, xmm0]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
            ("fsqrt_src_neg", [Microop(MicroopKind.FSQRT, [xmm0, xmm_neg]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
            ("fsqrt_src_16", [Microop(MicroopKind.FSQRT, [xmm0, xmm16]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
        ]
        for bname, mops, regex in bad_fsqrt:
            with self.subTest(bad=bname):
                crate = _make_crate(bname, mops)
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, bname)

    def test_fmax_fmin_native_differential_parity_and_fail_closed(self) -> None:
        """A5a: FMAX (MAXSD: F2 0F 5F) and FMIN (MINSD: F2 0F 5D) native vs
        MicroopInterpreter bitwise parity across orderings, +0.0/-0.0 ties,
        qNaN/sNaN in either operand (masked MXCSR exceptions), XMM0..15,
        live RFLAGS preservation, and fail-closed invalid operands."""
        self.assertEqual(MicroopKind.FMAX, 0x2E)
        self.assertEqual(MicroopKind.FMIN, 0x2F)

        def _make_crate(name: str, mops: list[Microop]) -> MicroopCrate:
            return MicroopCrate(
                name=name,
                target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[MicroopFn(name=name, microops=mops)], data_segment=DataSegment(data=b""))],
            )

        def _f64_bits(v: float) -> int:
            return struct.unpack("<Q", struct.pack("<d", v))[0]

        def _s64(u: int) -> int:
            return struct.unpack("<q", struct.pack("<Q", u))[0]

        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rdx = Operand.reg(PhysReg(RegClass.GPR, 2))
        stk0 = Operand.reg(PhysReg(RegClass.STACK, 0))
        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm1 = Operand.reg(PhysReg(RegClass.XMM, 1))
        xmm8 = Operand.reg(PhysReg(RegClass.XMM, 8))
        xmm15 = Operand.reg(PhysReg(RegClass.XMM, 15))
        xmm_neg = Operand.reg(PhysReg(RegClass.XMM, -1))
        xmm16 = Operand.reg(PhysReg(RegClass.XMM, 16))

        pos_zero = 0x0000000000000000
        neg_zero = 0x8000000000000000
        pos_inf = 0x7FF0000000000000
        neg_inf = 0xFFF0000000000000
        min_sub = 0x0000000000000001
        neg_sub = 0x8000000000000001
        qnan1 = 0x7FF8000000000123
        qnan2 = 0xFFF8000000000456
        snan1 = 0x7FF0000000000001
        snan2 = 0xFFF0000012345678

        pairs = [
            ("gt_pos", _f64_bits(5.5), _f64_bits(2.25)),
            ("lt_pos", _f64_bits(2.25), _f64_bits(5.5)),
            ("gt_neg", _f64_bits(-1.5), _f64_bits(-9.0)),
            ("lt_neg", _f64_bits(-9.0), _f64_bits(-1.5)),
            ("eq_val", _f64_bits(42.0), _f64_bits(42.0)),
            ("pos0_neg0", pos_zero, neg_zero),
            ("neg0_pos0", neg_zero, pos_zero),
            ("pos_inf_big", pos_inf, _f64_bits(1e300)),
            ("neg_inf_small", neg_inf, _f64_bits(-1e300)),
            ("subnormals_gt", min_sub, neg_sub),
            ("subnormals_lt", neg_sub, min_sub),
            ("qnan_dst", qnan1, _f64_bits(2.0)),
            ("qnan_src", _f64_bits(2.0), qnan1),
            ("snan_dst", snan1, _f64_bits(-3.0)),
            ("snan_src", _f64_bits(-3.0), snan1),
            ("snan_dst_neg0", snan1, neg_zero),
            ("neg0_snan_src", neg_zero, snan2),
            ("qnan_both", qnan1, qnan2),
            ("snan_both", snan1, snan2),
        ]

        # 1. Exact bitwise parity vs hardware SSE2 MAXSD/MINSD (low regs XMM0/1 & high regs XMM8/15)
        for kind in (MicroopKind.FMAX, MicroopKind.FMIN):
            lo_name = f"{kind.name.lower()}_lo"
            hi_name = f"{kind.name.lower()}_hi"
            lo_crate = _make_crate(lo_name, [
                Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, rdi]),
                Microop(MicroopKind.MOVQ_TO_XMM, [xmm1, rsi]),
                Microop(kind, [xmm0, xmm1]),
                Microop(MicroopKind.MOVQ_FROM_XMM, [rax, xmm0]),
                Microop(MicroopKind.RET, []),
            ])
            hi_crate = _make_crate(hi_name, [
                Microop(MicroopKind.MOVQ_TO_XMM, [xmm8, rdi]),
                Microop(MicroopKind.MOVQ_TO_XMM, [xmm15, rsi]),
                Microop(kind, [xmm8, xmm15]),
                Microop(MicroopKind.MOVQ_FROM_XMM, [rax, xmm8]),
                Microop(MicroopKind.RET, []),
            ])
            for label, a_bits, b_bits in pairs:
                for fn_name, crate in ((lo_name, lo_crate), (hi_name, hi_crate)):
                    with self.subTest(op=fn_name, case=label):
                        oracle = run_dropin_crate(crate, fn_name, [_s64(a_bits), _s64(b_bits)])
                        native = _run_materialized_native(crate, fn_name, [_s64(a_bits), _s64(b_bits)])
                        self.assertEqual(
                            native & 0xFFFFFFFFFFFFFFFF,
                            oracle & 0xFFFFFFFFFFFFFFFF,
                            f"{fn_name} {label}: native={hex(native & 0xFFFFFFFFFFFFFFFF)} oracle={hex(oracle & 0xFFFFFFFFFFFFFFFF)}",
                        )

            # 2. Live-RFLAGS preservation across FMAX/FMIN (MXCSR exception state not modeled)
            flag_name = f"{kind.name.lower()}_live_flags"
            flag_crate = _make_crate(flag_name, [
                Microop(MicroopKind.MOVQ_TO_XMM, [xmm8, rsi]),
                Microop(MicroopKind.MOVQ_TO_XMM, [xmm15, rdx]),
                Microop(MicroopKind.CMP_R, [rdi, Operand.imm(9), Operand.imm(64)]),
                Microop(kind, [xmm8, xmm15]),
                Microop(MicroopKind.BR_IF, [Operand.label(7), Operand.cond(CC_EQ)]),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(11)]),
                Microop(MicroopKind.RET, []),
                Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(22)]),
                Microop(MicroopKind.RET, []),
            ])
            for arg, expected in ((9, 22), (10, 11)):
                with self.subTest(op=flag_name, arg=arg):
                    oracle = run_dropin_crate(flag_crate, flag_name, [arg, _s64(snan1), _s64(neg_zero)])
                    native = _run_materialized_native(flag_crate, flag_name, [arg, _s64(snan1), _s64(neg_zero)])
                    self.assertEqual(oracle, expected)
                    self.assertEqual(native, oracle)

            # 3. Fail-closed malformed operands
            bad_cases = [
                (f"{kind.name}_arity0", [Microop(kind, []), Microop(MicroopKind.RET, [])], "expects 2 operands"),
                (f"{kind.name}_arity1", [Microop(kind, [xmm0]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
                (f"{kind.name}_arity3", [Microop(kind, [xmm0, xmm8, xmm15]), Microop(MicroopKind.RET, [])], "expects 2 operands"),
                (f"{kind.name}_dst_gpr", [Microop(kind, [rax, xmm0]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
                (f"{kind.name}_src_gpr", [Microop(kind, [xmm0, rax]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
                (f"{kind.name}_dst_stk", [Microop(kind, [stk0, xmm0]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
                (f"{kind.name}_src_imm", [Microop(kind, [xmm0, Operand.imm(4)]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
                (f"{kind.name}_src_mem", [Microop(kind, [xmm0, Operand.mem(PhysReg(RegClass.GPR, 0), 0)]), Microop(MicroopKind.RET, [])], "Expected XMM operand"),
                (f"{kind.name}_dst_neg", [Microop(kind, [xmm_neg, xmm0]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
                (f"{kind.name}_dst_16", [Microop(kind, [xmm16, xmm0]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
                (f"{kind.name}_src_neg", [Microop(kind, [xmm0, xmm_neg]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
                (f"{kind.name}_src_16", [Microop(kind, [xmm0, xmm16]), Microop(MicroopKind.RET, [])], "XMM index out of range"),
            ]
            for bname, mops, regex in bad_cases:
                with self.subTest(bad=bname):
                    crate = _make_crate(bname, mops)
                    with self.assertRaisesRegex(MaterializeError, regex):
                        materialize_crate_to_elf64(crate, bname)

    def test_gpr20_dedicated_fp_spill_layout_parity_and_fail_closed(self) -> None:
        """A6b-core: dedicated virtual GPR20 at scratch_base+96 is disjoint in Linux and
        MantleOS layouts, preserves GPR16..19 intermediates, red-zone [RSP-8], and FCMP
        flags across MOVQ spill/restore, and fails closed on GPR21/-1/mem-base/>2 virtuals."""
        from ubeloer_primitives.self_compiler.mom.native_materialize import (
            MANTLEOS_SCRATCH_BASE,
            SCRATCH_BASE,
            _PROFILE_LAYOUTS,
            _resolve_regs_with_layout,
            _scratch_addr,
        )

        # 1. Disjoint scratch_base+96 slot in both Linux and MantleOS layouts
        for profile, expected_base in (("linux", SCRATCH_BASE), ("mantleos", MANTLEOS_SCRATCH_BASE)):
            layout = _PROFILE_LAYOUTS[profile]
            self.assertEqual(layout.scratch_base, expected_base)
            g20_addr = layout.scratch_addr(20)
            self.assertEqual(g20_addr, expected_base + 96)
            other_slots = [
                layout.scratch_addr(16),
                layout.scratch_addr(17),
                layout.scratch_addr(18),
                layout.scratch_addr(19),
                layout.save_vreg0_addr,
                layout.save_vreg1_addr,
                layout.save_imm_tmp_addr,
                layout.result_addr,
                layout.save_rsp_addr,
                layout.save_rcx_addr,
                layout.save_cf_tmp0_addr,
                layout.save_cf_tmp1_addr,
                layout.flags_slot_addr,
                layout.flags_cf_slot_addr,
            ]
            for s in other_slots:
                self.assertGreaterEqual(
                    abs(g20_addr - s), 8,
                    f"{profile}: GPR20 slot {hex(g20_addr)} overlaps {hex(s)}",
                )
        self.assertEqual(_scratch_addr(20), SCRATCH_BASE + 96)
        with self.assertRaises(MaterializeError):
            _scratch_addr(21)

        def _make_crate(name: str, mops: list[Microop]) -> MicroopCrate:
            return MicroopCrate(
                name=name,
                target=Target.X86_64Linux,
                modules=[MicroopModule(name="m", functions=[MicroopFn(name=name, microops=mops)], data_segment=DataSegment(data=b""))],
            )

        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
        rsi = Operand.reg(PhysReg(RegClass.GPR, 6))
        rsp_phys = PhysReg(RegClass.GPR, 4)
        g16 = Operand.reg(PhysReg(RegClass.GPR, 16))
        g17 = Operand.reg(PhysReg(RegClass.GPR, 17))
        g18 = Operand.reg(PhysReg(RegClass.GPR, 18))
        g19 = Operand.reg(PhysReg(RegClass.GPR, 19))
        g20 = Operand.reg(PhysReg(RegClass.GPR, 20))
        gpr20_phys = PhysReg(RegClass.GPR, 20)
        gpr21 = Operand.reg(PhysReg(RegClass.GPR, 21))
        gpr_neg = Operand.reg(PhysReg(RegClass.GPR, -1))
        xmm0 = Operand.reg(PhysReg(RegClass.XMM, 0))
        xmm1 = Operand.reg(PhysReg(RegClass.XMM, 1))
        xmm6 = Operand.reg(PhysReg(RegClass.XMM, 6))

        # 2. Native vs interpreter parity: GPR20 MOVQ spill/restore preserves live GPR16..19,
        #    nonvolatile XMM6, and SysV red-zone [RSP-8] across exact bit patterns (-0.0, qNaN, sNaN).
        rt_crate = _make_crate("gpr20_spill_rt", [
            Microop(MicroopKind.LOAD_IMM, [g16, Operand.imm(0x1111)]),
            Microop(MicroopKind.LOAD_IMM, [g17, Operand.imm(0x2222)]),
            Microop(MicroopKind.LOAD_IMM, [g18, Operand.imm(0x4444)]),
            Microop(MicroopKind.LOAD_IMM, [g19, Operand.imm(0x8888)]),
            Microop(MicroopKind.STORE_R, [Operand.mem(rsp_phys, -8), g19, Operand.imm(8)]),
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm6, g17]),
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, rdi]),
            Microop(MicroopKind.MOVQ_FROM_XMM, [g20, xmm0]),
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, rsi]),
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, g20]),
            Microop(MicroopKind.MOVQ_FROM_XMM, [rax, xmm0]),
            Microop(MicroopKind.XOR_R, [rax, g16]),
            Microop(MicroopKind.XOR_R, [rax, g17]),
            Microop(MicroopKind.XOR_R, [rax, g18]),
            Microop(MicroopKind.XOR_R, [rax, g19]),
            Microop(MicroopKind.LOAD_R, [g18, Operand.mem(rsp_phys, -8), Operand.imm(8)]),
            Microop(MicroopKind.XOR_R, [rax, g18]),
            Microop(MicroopKind.MOVQ_FROM_XMM, [g18, xmm6]),
            Microop(MicroopKind.XOR_R, [rax, g18]),
            Microop(MicroopKind.RET, []),
        ])
        for label, bits in (
            ("neg_zero", 0x8000000000000000),
            ("qnan", 0x7FF8000000000123),
            ("snan", 0x7FF0000000000001),
            ("forty_two", 0x4045000000000000),
        ):
            s_in = struct.unpack("<q", struct.pack("<Q", bits))[0]
            with self.subTest(gpr20_rt=label):
                oracle = run_dropin_crate(rt_crate, "gpr20_spill_rt", [s_in, 0])
                native = _run_materialized_native(rt_crate, "gpr20_spill_rt", [s_in, 0])
                self.assertEqual(native & 0xFFFFFFFFFFFFFFFF, oracle & 0xFFFFFFFFFFFFFFFF)

        # 3. FCMP flags survive MOVQ_TO_XMM restore from GPR20 before BR_IF
        fcmp_crate = _make_crate("gpr20_fcmp_flags", [
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, rdi]),
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm1, rsi]),
            Microop(MicroopKind.MOVQ_FROM_XMM, [g20, xmm0]),
            Microop(MicroopKind.FCMP, [xmm1, xmm0]),
            Microop(MicroopKind.MOVQ_TO_XMM, [xmm0, g20]),
            Microop(MicroopKind.BR_IF, [Operand.label(8), Operand.cond(CC_ULT)]),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(10)]),
            Microop(MicroopKind.RET, []),
            Microop(MicroopKind.LOAD_IMM, [rax, Operand.imm(20)]),
            Microop(MicroopKind.RET, []),
        ])
        two = struct.unpack("<q", struct.pack("<d", 2.0))[0]
        five = struct.unpack("<q", struct.pack("<d", 5.0))[0]
        for label, a_i, b_i, expected in (("lt", five, two, 20), ("gt", two, five, 10), ("eq", five, five, 10)):
            with self.subTest(gpr20_fcmp=label):
                oracle = run_dropin_crate(fcmp_crate, "gpr20_fcmp_flags", [a_i, b_i])
                native = _run_materialized_native(fcmp_crate, "gpr20_fcmp_flags", [a_i, b_i])
                self.assertEqual(oracle, expected)
                self.assertEqual(native, oracle)

        # 4. Fail-closed: GPR20 as memory base, GPR21/-1 out of range, and >2 virtual GPRs per mop
        bad_gpr20 = [
            ("load_base_gpr20", [Microop(MicroopKind.LOAD_R, [rax, Operand.mem(gpr20_phys, 0), Operand.imm(8)]), Microop(MicroopKind.RET, [])], "GPR20"),
            ("load_byte_base_gpr20", [Microop(MicroopKind.LOAD_BYTE_R, [rax, Operand.mem(gpr20_phys, 0)]), Microop(MicroopKind.RET, [])], "GPR20"),
            ("store_base_gpr20", [Microop(MicroopKind.STORE_R, [Operand.mem(gpr20_phys, 0), rax, Operand.imm(8)]), Microop(MicroopKind.RET, [])], "GPR20"),
            ("store_byte_base_gpr20", [Microop(MicroopKind.STORE_BYTE_R, [Operand.mem(gpr20_phys, 0), rax]), Microop(MicroopKind.RET, [])], "GPR20"),
            ("lea_base_gpr20", [Microop(MicroopKind.LEA, [rax, Operand.mem(gpr20_phys, 8)]), Microop(MicroopKind.RET, [])], "GPR20"),
            ("atomic_base_gpr20", [Microop(MicroopKind.ATOMIC_STORE, [Operand.mem(gpr20_phys, 0), rax, Operand.imm(8)]), Microop(MicroopKind.RET, [])], "base"),
            ("mov_gpr21", [Microop(MicroopKind.MOV_R, [gpr21, rax]), Microop(MicroopKind.RET, [])], "GPR index out of range"),
            ("mov_gpr_neg", [Microop(MicroopKind.MOV_R, [gpr_neg, rax]), Microop(MicroopKind.RET, [])], "GPR index out of range"),
        ]
        for bname, mops, regex in bad_gpr20:
            with self.subTest(bad_gpr20=bname):
                crate = _make_crate(bname, mops)
                with self.assertRaisesRegex(MaterializeError, regex):
                    materialize_crate_to_elf64(crate, bname)

        # Max-2-virtual-GPRs-per-microop exhaustion remains fail-closed with GPR20
        with self.assertRaisesRegex(MaterializeError, "Scratch register exhaustion"):
            _resolve_regs_with_layout(bytearray(), [16, 17, 20], [], _PROFILE_LAYOUTS["linux"])


if __name__ == "__main__":
    unittest.main()


def test_process_start_rejects_invalid_argv():
    from ubeloer_primitives.self_compiler.mom.native_materialize import (
        MaterializeError, _emit_linux_process_start,
    )
    import pytest
    for argv in ([], ["x"] * 9, ["a\0b"], ["é"], ["x" * 65], [1]):
        with pytest.raises(MaterializeError):
            _emit_linux_process_start(argv)


def test_process_start_emits_jump_and_stack():
    from ubeloer_primitives.self_compiler.mom.native_materialize import _emit_linux_process_start
    stub, fix = _emit_linux_process_start(["fixture", "hello"])
    assert stub[fix - 1] == 0xE9
    assert fix + 4 == len(stub)


def test_process_environment_stack_and_bounds():
    from unittest.mock import patch
    from ubeloer_primitives.self_compiler.mom import native_materialize as m
    import pytest
    import struct

    stores = {}
    current = [None]
    def mov(buf, reg, value):
        current[0] = value
    def store(buf, address, reg):
        stores[address] = current[0]
    with patch.object(m, "_emit_mov_r64_imm64", mov), patch.object(m, "_emit_mov_abs32_store", store):
        m._emit_linux_process_start(["prog", "arg"], ["A=hello", "B="])
    base = m.MANTLEOS_STACK_TOP - 4096
    frame = b"".join(struct.pack("<Q", stores[a]) for a in sorted(stores))
    words = struct.unpack_from("<9Q", frame)
    assert words[0] == 2 and words[3] == 0 and words[6:9] == (0, 0, 0)
    for pointer, value in zip((words[1], words[2], words[4], words[5]),
                              (b"prog\0", b"arg\0", b"A=hello\0", b"B=\0")):
        assert frame[pointer-base:pointer-base+len(value)] == value
    assert m._emit_linux_process_start(["prog"]) == m._emit_linux_process_start(["prog"], [])
    for env in (["A=x"] * 2, ["x"] * 9, ["=x"], ["x"], ["A=é"], ["A=\0"], ["A=" + "x" * 63], "A=x", [1]):
        with pytest.raises(m.MaterializeError):
            m._emit_linux_process_start(["prog"], env)
