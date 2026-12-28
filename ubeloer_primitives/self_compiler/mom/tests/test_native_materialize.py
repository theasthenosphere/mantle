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

TOOLS_DIR = Path(__file__).resolve().parents[4] / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
from ubeloer_compile import validate_linux_elf

from ubeloer_primitives.self_compiler.mom.dropin_runner import (
    lift_dropin_binary,
    run_dropin_crate,
)
from ubeloer_primitives.self_compiler.mom.elf_lifter import lift_function_bytes
from ubeloer_primitives.self_compiler.mom.microop import (
    CC_EQ,
    CC_NE,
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
from ubeloer_primitives.self_compiler.mom.native_materialize import (
    CODE_VADDR,
    FS_TLS_BASE,
    GS_TLS_BASE,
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
        """Regression for OpenCode review blocker #1: SHL_R / ALU ops are flag-inert
        in the MOM oracle and must preserve prior CMP_R/TEST_R flags natively."""
        # Exact OpenCode repro: cmp rdi, 1; shl rdi, 1; je +6; mov eax, 2; ret; mov eax, 1; ret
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
        for arg, expected in ((1, 1), (2, 2), (0, 2)):
            oracle = run_dropin_crate(crate, "repro_shl_flags", [arg])
            native = _run_materialized_native(crate, "repro_shl_flags", [arg])
            self.assertEqual(oracle, expected)
            self.assertEqual(native, oracle, f"flag preservation mismatch for arg={arg}")

        # Also verify RSP SUB_R/ADD_R (lowered via flag-inert LEA) + XOR_R preserve live flags
        rax = Operand.reg(PhysReg(RegClass.GPR, 0))
        rdi = Operand.reg(PhysReg(RegClass.GPR, 7))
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
        fn = MicroopFn(name="bad", microops=[Microop(kind=MicroopKind.FADD, operands=[])])
        mod = MicroopModule(name="m", functions=[fn], data_segment=DataSegment(data=b""))
        crate = MicroopCrate(name="c", target=Target.X86_64Linux, modules=[mod])
        with self.assertRaisesRegex(MaterializeError, "unsupported MicroopKind FADD"):
            materialize_crate_to_elf64(crate, "bad")
        with self.assertRaisesRegex(MaterializeError, "Entry function 'missing' not found"):
            materialize_crate_to_elf64(crate, "missing")


if __name__ == "__main__":
    unittest.main()
