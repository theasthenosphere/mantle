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
from ubeloer_primitives.self_compiler.mom.microop import (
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
