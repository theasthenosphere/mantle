#!/usr/bin/env python3
"""End-to-end differential parity and fail-closed tests for Windows PE32+ MOM lifter."""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
import unittest

from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64
from ubeloer_primitives.self_compiler.mom.microop import Target
from ubeloer_primitives.self_compiler.mom.pe_lifter import (
    IMAGE_FILE_MACHINE_AMD64,
    PeLiftError,
    build_minimal_pe32plus,
    lift_pe32plus_to_mom,
    parse_pe32plus,
    run_lifted_pe_function,
)


def _compile_win64_c_to_pe(c_source: str, opt_level: str) -> bytes:
    """Compile C with GCC Microsoft x64 ABI (-mabi=ms) and package into a PE32+ image."""
    with tempfile.TemporaryDirectory(prefix="pe-lifter-test-") as td:
        tdp = Path(td)
        src = tdp / "win_mod.c"
        obj = tdp / "win_mod.o"
        src.write_text(c_source, encoding="utf-8")
        subprocess.run(
            [
                "gcc",
                f"-{opt_level}",
                "-mabi=ms",
                "-fno-asynchronous-unwind-tables",
                "-fno-stack-protector",
                "-fno-pic",
                "-fno-pie",
                "-mno-sse",
                "-c",
                str(src),
                "-o",
                str(obj),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        elf = parse_elf64(obj.read_bytes())
        text_sec = elf.sections_by_name[".text"]
        text_buf = bytearray(text_sec.data)
        exports = {}
        sym_offsets = {}
        for sym in elf.symbols:
            if sym.st_type == 2 and sym.st_shndx == text_sec.index and sym.st_size > 0 and sym.name:
                exports[sym.name] = sym.st_value
                sym_offsets[sym.index] = sym.st_value
        # Link internal PC32/PLT32 relocations within .text (as a PE linker does)
        for rl in elf.relocs_by_section.get(text_sec.index, []):
            if rl.r_sym in sym_offsets and rl.r_type in (2, 4):  # R_X86_64_PC32 / PLT32
                rel32 = (sym_offsets[rl.r_sym] + rl.r_addend - rl.r_offset) & 0xFFFFFFFF
                struct.pack_into("<I", text_buf, rl.r_offset, rel32)
        entry_off = exports.get("win_entry", min(exports.values()))
        return build_minimal_pe32plus(bytes(text_buf), exports=exports, entry_offset=entry_off)


class PeLifterTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("gcc"), "gcc required for Windows x64 ABI differential tests")
    def test_win64_abi_six_args_shadow_space_and_internal_calls(self) -> None:
        c_code = """
        #include <stdint.h>

        __attribute__((noinline))
        int64_t win_mix(int64_t a, int64_t b) {
            int64_t x = (a * 31) ^ (b + 17);
            return x + ((a & 0xff) << 3);
        }

        int64_t win_six_args(
            int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, int64_t f
        ) {
            int64_t m1 = win_mix(a + e, b + f);
            int64_t m2 = win_mix(c - f, d + e * 3);
            return m1 + m2 + (e * 7) - (f * 5);
        }

        int64_t win_fib_loop(int64_t n) {
            int64_t a = 0, b = 1;
            for (int64_t i = 0; i < n; i++) {
                int64_t t = a + b;
                a = b;
                b = t;
            }
            return a;
        }
        """

        def py_mix(a: int, b: int) -> int:
            x = (a * 31) ^ (b + 17)
            return x + ((a & 0xFF) << 3)

        def py_six_args(a: int, b: int, c: int, d: int, e: int, f: int) -> int:
            m1 = py_mix(a + e, b + f)
            m2 = py_mix(c - f, d + e * 3)
            return m1 + m2 + (e * 7) - (f * 5)

        for opt in ("O0", "O1", "O2"):
            with self.subTest(opt=opt):
                pe_bytes = _compile_win64_c_to_pe(c_code, opt)
                img = parse_pe32plus(pe_bytes)
                self.assertEqual(img.machine, IMAGE_FILE_MACHINE_AMD64)
                self.assertIn("win_six_args", img.exports_by_name)
                self.assertIn("win_mix", img.exports_by_name)
                self.assertIn("win_fib_loop", img.exports_by_name)

                crate = lift_pe32plus_to_mom(pe_bytes, module_name=f"win64_{opt}")
                for args in (
                    [1, 2, 3, 4, 5, 6],
                    [100, -50, 77, 13, 29, -11],
                    [0, 0, 0, 0, 42, 99],
                ):
                    got = run_lifted_pe_function(crate, "win_six_args", args)
                    want = py_six_args(*args)
                    self.assertEqual(got, want, f"opt={opt} args={args}")

                for n, fib in ((0, 0), (1, 1), (10, 55), (20, 6765)):
                    self.assertEqual(run_lifted_pe_function(crate, "win_fib_loop", [n]), fib)

    def test_entrypoint_only_pe32plus_exe_lifts_and_runs(self) -> None:
        # mov rax, rcx; add rax, rdx; ret  (Windows x64: arg0 + arg1)
        code = bytes([0x48, 0x89, 0xC8, 0x48, 0x01, 0xD0, 0xC3, 0xCC, 0xCC])
        pe_bytes = build_minimal_pe32plus(code, exports={}, entry_offset=0)
        crate = lift_pe32plus_to_mom(pe_bytes, module_name="tiny_exe")
        self.assertEqual(crate.target, Target.X86_64Windows)
        self.assertEqual(run_lifted_pe_function(crate, "_entry", [19, 23]), 42)
        self.assertEqual(run_lifted_pe_function(crate, "_entry", [-10, 52]), 42)

    def test_fail_closed_pe_header_and_opcode_rejections(self) -> None:
        valid_code = bytes([0x48, 0x89, 0xC8, 0xC3])  # mov rax, rcx; ret
        base = bytearray(build_minimal_pe32plus(valid_code, exports={"id": 0}))

        # 1. Truncated / non-MZ
        with self.assertRaisesRegex(PeLiftError, "too small"):
            parse_pe32plus(b"MZ")
        bad_mz = bytearray(base)
        bad_mz[0:2] = b"EL"
        with self.assertRaisesRegex(PeLiftError, "MZ"):
            parse_pe32plus(bytes(bad_mz))

        # 2. Bad PE\0\0 signature
        bad_pe = bytearray(base)
        (e_lfanew,) = struct.unpack_from("<I", bad_pe, 0x3C)
        bad_pe[e_lfanew : e_lfanew + 4] = b"PX\x00\x00"
        with self.assertRaisesRegex(PeLiftError, "NT header"):
            parse_pe32plus(bytes(bad_pe))

        # 3. Non-AMD64 machine (x86 0x014C)
        bad_mach = bytearray(base)
        struct.pack_into("<H", bad_mach, e_lfanew + 4, 0x014C)
        with self.assertRaisesRegex(PeLiftError, "0x8664"):
            parse_pe32plus(bytes(bad_mach))

        # 4. 32-bit PE32 Optional Header magic (0x010B)
        bad_magic = bytearray(base)
        struct.pack_into("<H", bad_magic, e_lfanew + 24, 0x010B)
        with self.assertRaisesRegex(PeLiftError, "0x020B"):
            parse_pe32plus(bytes(bad_magic))

        # 5. Truncated section raw data
        with self.assertRaisesRegex(PeLiftError, "exceeds file size"):
            parse_pe32plus(bytes(base[:-16]))

        # 6. Forwarded export (point export function RVA inside Export Directory)
        fwd = bytearray(base)
        exp_rva, _exp_sz = struct.unpack_from("<II", fwd, e_lfanew + 24 + 112)
        img = parse_pe32plus(bytes(fwd))
        funcs_rva = struct.unpack_from("<I", fwd, img.rva_to_file_offset(exp_rva) + 28)[0]
        funcs_off = img.rva_to_file_offset(funcs_rva)
        struct.pack_into("<I", fwd, funcs_off, exp_rva + 4)
        with self.assertRaisesRegex(PeLiftError, "Forwarded"):
            parse_pe32plus(bytes(fwd))

        # 7. Unsupported x86-64 opcode (UD2: 0x0F 0x0B) fails closed during lift
        bad_op_pe = build_minimal_pe32plus(bytes([0x0F, 0x0B, 0xC3]), exports={"bad": 0})
        with self.assertRaisesRegex(PeLiftError, "Failed lifting"):
            lift_pe32plus_to_mom(bad_op_pe)

        # 8. Non-empty Import Directory, Base Relocation Directory, and TLS Directory fail closed
        for dir_idx, pattern in (
            (1, "external DLL imports"),
            (5, "base relocations"),
            (9, "TLS callbacks"),
            (13, "external DLL imports"),
        ):
            mut = bytearray(base)
            struct.pack_into("<II", mut, e_lfanew + 24 + 112 + dir_idx * 8, 0x2000, 0x28)
            with self.assertRaisesRegex(PeLiftError, pattern):
                lift_pe32plus_to_mom(bytes(mut))

        # 9. Non-executable PE data section (.rdata) fails closed until PE RVA data remapping is wired
        pe_with_rdata = build_minimal_pe32plus(valid_code, exports={"id": 0}, rdata_bytes=b"hello\x00")
        with self.assertRaisesRegex(PeLiftError, "non-executable data section"):
            lift_pe32plus_to_mom(pe_with_rdata)


if __name__ == "__main__":
    unittest.main()
