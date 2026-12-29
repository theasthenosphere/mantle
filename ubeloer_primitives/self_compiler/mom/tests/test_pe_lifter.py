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


def _compile_win64_c_to_pe(c_source: str, opt_level: str, pic: bool = False) -> bytes:
    """Compile C with GCC Microsoft x64 ABI (-mabi=ms) and package into a PE32+ image."""
    with tempfile.TemporaryDirectory(prefix="pe-lifter-test-") as td:
        tdp = Path(td)
        src = tdp / "win_mod.c"
        obj = tdp / "win_mod.o"
        src.write_text(c_source, encoding="utf-8")
        pic_flags = ["-fPIC"] if pic else ["-fno-pic", "-fno-pie"]
        subprocess.run(
            [
                "gcc",
                f"-{opt_level}",
                "-mabi=ms",
                "-fno-asynchronous-unwind-tables",
                "-fno-stack-protector",
                *pic_flags,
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
        pdata_entries = []
        sym_text_offsets = {}
        for sym in elf.symbols:
            if sym.st_type == 2 and sym.st_shndx == text_sec.index and sym.st_size > 0 and sym.name:
                exports[sym.name] = sym.st_value
                pdata_entries.append((sym.st_value, sym.st_value + sym.st_size))
                sym_text_offsets[sym.index] = sym.st_value

        # Collect .rodata* and .data sections to pack as PE32+ .rdata and .data
        rdata_buf = bytearray()
        data_buf = bytearray()
        ro_sec_offsets = {}
        rw_sec_offsets = {}
        for sec in elf.sections:
            if sec.sh_size == 0:
                continue
            if sec.name == ".rodata" or sec.name.startswith(".rodata."):
                aligned = (len(rdata_buf) + 15) & ~15
                rdata_buf.extend(b"\x00" * (aligned - len(rdata_buf)))
                ro_sec_offsets[sec.index] = aligned
                rdata_buf.extend(sec.data[: sec.sh_size])
            elif sec.name == ".data":
                aligned = (len(data_buf) + 15) & ~15
                data_buf.extend(b"\x00" * (aligned - len(data_buf)))
                rw_sec_offsets[sec.index] = aligned
                data_buf.extend(sec.data[: sec.sh_size])

        # Compute PE section RVAs matching build_minimal_pe32plus layout
        def align_up(v: int, a: int) -> int:
            return (v + a - 1) & ~(a - 1)

        text_rva = 0x1000
        next_rva = align_up(text_rva + len(text_buf), 0x1000)
        if exports:
            # Estimate .edata size (always < 0x1000 in tests)
            next_rva = align_up(next_rva + 0x100, 0x1000)
        rdata_rva = next_rva if rdata_buf else 0
        if rdata_buf:
            next_rva = align_up(next_rva + len(rdata_buf), 0x1000)
        data_rva = next_rva if data_buf else 0

        sym_rvas = {}
        for sym in elf.symbols:
            if sym.index in sym_text_offsets:
                sym_rvas[sym.index] = text_rva + sym_text_offsets[sym.index]
            elif sym.st_shndx in ro_sec_offsets:
                sym_rvas[sym.index] = rdata_rva + ro_sec_offsets[sym.st_shndx] + sym.st_value
            elif sym.st_shndx in rw_sec_offsets:
                sym_rvas[sym.index] = data_rva + rw_sec_offsets[sym.st_shndx] + sym.st_value

        # Link PC32/PLT32 relocations within .text (both internal calls and RIP-relative data)
        for rl in elf.relocs_by_section.get(text_sec.index, []):
            if rl.r_sym in sym_rvas and rl.r_type in (2, 4):  # R_X86_64_PC32 / PLT32
                rel32 = (sym_rvas[rl.r_sym] + rl.r_addend - (text_rva + rl.r_offset)) & 0xFFFFFFFF
                struct.pack_into("<I", text_buf, rl.r_offset, rel32)

        entry_off = exports.get("win_entry", min(exports.values()))
        return build_minimal_pe32plus(
            bytes(text_buf),
            exports=exports,
            entry_offset=entry_off,
            rdata_bytes=bytes(rdata_buf),
            data_bytes=bytes(data_buf),
            pdata_entries=pdata_entries,
        )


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
            (1, "import"),
            (5, "base relocations"),
            (9, "TLS callbacks"),
            (13, "external DLL imports"),
        ):
            mut = bytearray(base)
            struct.pack_into("<II", mut, e_lfanew + 24 + 112 + dir_idx * 8, 0x2000, 0x28)
            with self.assertRaisesRegex(PeLiftError, pattern):
                lift_pe32plus_to_mom(bytes(mut))

        # 9. Unmapped RIP-relative data access (pointing outside any PE data section) fails closed
        # mov rax, [rip + 0x5000]; ret
        unmapped_rip = bytes([0x48, 0x8B, 0x05, 0x00, 0x50, 0x00, 0x00, 0xC3])
        pe_unmapped = build_minimal_pe32plus(unmapped_rip, exports={"bad_rip": 0}, rdata_bytes=b"hello\x00")
        with self.assertRaisesRegex(PeLiftError, "RIP-relative"):
            lift_pe32plus_to_mom(pe_unmapped)

    def test_pdata_exact_bounds_skip_unliftable_gap_bytes(self) -> None:
        # fn1: mov rax, rcx; ret (4 bytes), followed by 2-byte UD2 gap, then fn2: mov rax, rdx; ret
        code = bytes([0x48, 0x89, 0xC8, 0xC3, 0x0F, 0x0B, 0x48, 0x89, 0xD0, 0xC3])
        pe_bytes = build_minimal_pe32plus(
            code,
            exports={"fn1": 0, "fn2": 6},
            pdata_entries=[(0, 4), (6, 10)],
        )
        crate = lift_pe32plus_to_mom(pe_bytes, module_name="pdata_exact")
        self.assertEqual(crate.target, Target.X86_64Windows)
        self.assertEqual(run_lifted_pe_function(crate, "fn1", [11, 22]), 11)
        self.assertEqual(run_lifted_pe_function(crate, "fn2", [11, 22]), 22)

        # Overlapping .pdata records must fail closed
        bad_overlap = build_minimal_pe32plus(
            code,
            exports={"fn1": 0, "fn2": 6},
            pdata_entries=[(0, 8), (6, 10)],
        )
        with self.assertRaisesRegex(PeLiftError, "Overlapping .pdata"):
            parse_pe32plus(bad_overlap)

        # Out-of-executable-section .pdata record must fail closed
        bad_oob = build_minimal_pe32plus(
            code,
            exports={"fn1": 0},
            pdata_entries=[(0, 0x400)],
        )
        with self.assertRaisesRegex(PeLiftError, "outside executable section"):
            parse_pe32plus(bad_oob)

        # Exception directory size extending past its containing section's raw_size must fail closed
        bad_exc_sec = bytearray(pe_bytes)
        (e_lfanew,) = struct.unpack_from("<I", bad_exc_sec, 0x3C)
        exc_rva, _exc_sz = struct.unpack_from("<II", bad_exc_sec, e_lfanew + 24 + 112 + 3 * 8)
        struct.pack_into("<II", bad_exc_sec, e_lfanew + 24 + 112 + 3 * 8, exc_rva, 0x204)
        with self.assertRaisesRegex(PeLiftError, "exceeds section bounds"):
            parse_pe32plus(bytes(bad_exc_sec))

    def test_pdata_discovers_unexported_helper_called_from_entrypoint_across_gap(self) -> None:
        # _entry (off 0..8):   call +4 (off 10); add rax, 1; ret
        #   bytes: e8 05 00 00 00  48 83 c0 01  c3  (10 bytes: 0..10)
        # gap (off 10..12):    0f 0b (UD2 — unliftable if not bounded by .pdata!)
        # unexported helper (off 12..19): mov rax, rcx; add rax, rdx; ret (7 bytes: 12..19)
        code = bytes([
            0xE8, 0x07, 0x00, 0x00, 0x00,  # call off 12 (next_ip=5, rel32=7)
            0x48, 0x83, 0xC0, 0x01,        # add rax, 1
            0xC3,                          # ret
            0x0F, 0x0B,                    # UD2 gap
            0x48, 0x89, 0xC8,              # mov rax, rcx
            0x48, 0x01, 0xD0,              # add rax, rdx
            0xC3,                          # ret
        ])
        pe_bytes = build_minimal_pe32plus(
            code,
            exports={},
            entry_offset=0,
            pdata_entries=[(0, 10), (12, 19)],
        )
        crate = lift_pe32plus_to_mom(pe_bytes, module_name="unexported_helper")
        fn_names = [f.name for f in crate.modules[0].functions]
        self.assertIn("_entry", fn_names)
        self.assertIn("sub_100c", fn_names)
        self.assertEqual(run_lifted_pe_function(crate, "_entry", [20, 21]), 42)

    def test_pe32plus_nobits_bss_zero_init_and_mutation(self) -> None:
        # .text at RVA 0x1000, .bss (raw_size=0, virtual_size=64) at RVA 0x2000 (no exports -> no .edata)
        # Function _entry:
        #   off 0..7:   mov rax, [rip + (0x2000 - 0x1007)]   -> reads initial 0 from .bss
        #   off 7..10:  add rax, rcx                         -> 0 + arg0
        #   off 10..17: mov [rip + (0x2000 - 0x1011)], rax   -> writes arg0 to .bss
        #   off 17..24: add rax, [rip + (0x2000 - 0x1018)]   -> arg0 + arg0 (proves mutation persisted)
        #   off 24:     ret
        d1 = struct.pack("<i", 0x2000 - 0x1007)
        d2 = struct.pack("<i", 0x2000 - 0x1011)
        d3 = struct.pack("<i", 0x2000 - 0x1018)
        code = (
            bytes([0x48, 0x8B, 0x05]) + d1
            + bytes([0x48, 0x01, 0xC8])
            + bytes([0x48, 0x89, 0x05]) + d2
            + bytes([0x48, 0x03, 0x05]) + d3
            + bytes([0xC3])
        )
        pe_bytes = build_minimal_pe32plus(code, exports={}, entry_offset=0, bss_size=64)
        img = parse_pe32plus(pe_bytes)
        bss = img.sections_by_name[".bss"]
        self.assertEqual(bss.raw_size, 0)
        self.assertEqual(bss.virtual_size, 64)
        crate = lift_pe32plus_to_mom(pe_bytes, module_name="bss_test")
        self.assertEqual(crate.target, Target.X86_64Windows)
        self.assertEqual(run_lifted_pe_function(crate, "_entry", [21]), 42)
        self.assertEqual(run_lifted_pe_function(crate, "_entry", [-15]), -30)

    def test_pe32plus_import_directory_parsing_and_concrete_fail_closed_diagnostics(self) -> None:
        code = bytes([0x48, 0x89, 0xC8, 0xC3])
        pe_bytes = build_minimal_pe32plus(
            code,
            exports={},
            entry_offset=0,
            imports={
                "kernel32.dll": ["ExitProcess", "WriteFile"],
                "ntdll.dll": [42],
            },
        )
        img = parse_pe32plus(pe_bytes)
        self.assertTrue(img.imports_present)
        self.assertEqual(
            [imp.label for imp in img.imports],
            ["kernel32.dll!ExitProcess", "kernel32.dll!WriteFile", "ntdll.dll!#42"],
        )
        self.assertEqual(img.imports[2].ordinal, 42)
        self.assertIsNone(img.imports[2].name)
        self.assertGreater(img.imports[0].iat_rva, 0)

        # Lifting must remain fail-closed and report exact unresolved DLL!symbol names
        with self.assertRaisesRegex(
            PeLiftError,
            r"unresolved imports: kernel32\.dll!ExitProcess, kernel32\.dll!WriteFile, ntdll\.dll!#42",
        ):
            lift_pe32plus_to_mom(pe_bytes)

        # Section-local bound: import directory size extending past .idata raw_size fails closed
        bad_sz = bytearray(pe_bytes)
        (e_lfanew,) = struct.unpack_from("<I", bad_sz, 0x3C)
        imp_rva, _imp_sz = struct.unpack_from("<II", bad_sz, e_lfanew + 24 + 120)
        struct.pack_into("<II", bad_sz, e_lfanew + 24 + 120, imp_rva, 0x400)
        with self.assertRaisesRegex(PeLiftError, "exceeds section bounds"):
            parse_pe32plus(bytes(bad_sz))

        # Out-of-bounds DLL name RVA in first import descriptor fails closed
        bad_dll = bytearray(pe_bytes)
        imp_off = img.rva_to_file_offset(imp_rva)
        struct.pack_into("<I", bad_dll, imp_off + 12, 0x99999)
        with self.assertRaisesRegex(PeLiftError, "DLL name RVA"):
            parse_pe32plus(bytes(bad_dll))

        # Out-of-bounds thunk table RVA fails closed
        bad_thunk = bytearray(pe_bytes)
        struct.pack_into("<I", bad_thunk, imp_off, 0x88888)
        with self.assertRaisesRegex(PeLiftError, "thunk table RVA"):
            parse_pe32plus(bytes(bad_thunk))

        # Section-boundary C-string tests: DLL name / hint-name lacking NUL before section raw_size end
        # (even though NUL bytes exist after the section in the file!)
        idata_sec = img.sections_by_name[".idata"]
        idata_end = idata_sec.raw_offset + idata_sec.raw_size
        # Place non-NUL bytes at the last 6 bytes of .idata and append a NUL byte in trailing file data
        bad_dll_str = bytearray(pe_bytes) + b"\x00" * 16
        bad_dll_str[idata_end - 6 : idata_end] = b"ABCDEF"
        struct.pack_into("<I", bad_dll_str, imp_off + 12, idata_sec.virtual_address + idata_sec.raw_size - 6)
        with self.assertRaisesRegex(PeLiftError, "exceeds section '.idata' raw bounds"):
            parse_pe32plus(bytes(bad_dll_str))

        # Hint/name C-string crossing .idata raw_size end into trailing file NUL fails closed
        bad_hn_str = bytearray(pe_bytes) + b"\x00" * 16
        bad_hn_str[idata_end - 6 : idata_end] = b"\x00\x00ABCD"
        orig_ft_rva = struct.unpack_from("<I", bad_hn_str, imp_off)[0]
        orig_ft_off = img.rva_to_file_offset(orig_ft_rva)
        struct.pack_into("<Q", bad_hn_str, orig_ft_off, idata_sec.virtual_address + idata_sec.raw_size - 6)
        with self.assertRaisesRegex(PeLiftError, "exceeds section '.idata' raw bounds"):
            parse_pe32plus(bytes(bad_hn_str))

        # Derived 8-byte IAT slot extending past .idata raw_size end fails closed
        bad_iat = bytearray(pe_bytes) + b"\x00" * 16
        struct.pack_into("<I", bad_iat, imp_off + 16, idata_sec.virtual_address + idata_sec.raw_size - 4)
        with self.assertRaisesRegex(PeLiftError, "IAT slot 0.*exceeds section bounds"):
            parse_pe32plus(bytes(bad_iat))

        # Missing null-terminator descriptor (shrink import_size to exclude the trailing zero descriptor)
        bad_unterm = bytearray(pe_bytes)
        struct.pack_into("<II", bad_unterm, e_lfanew + 24 + 120, imp_rva, 40)
        with self.assertRaisesRegex(PeLiftError, "missing null terminator descriptor"):
            parse_pe32plus(bytes(bad_unterm))

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for Windows x64 .rdata/.data tests")
    def test_pe32plus_rdata_lookup_tables_and_mutable_data_globals(self) -> None:
        c_code = """
        #include <stdint.h>

        static const int64_t WEIGHTS[4] = { 3, -5, 7, 11 };
        static const uint64_t SBOX[8] = {
            0x13579BDFULL, 0x2468ACE0ULL, 0x10203040ULL, 0x50607080ULL,
            0x0F1E2D3CULL, 0x4B5A6978ULL, 0x8796A5B4ULL, 0xC3D2E1F0ULL
        };
        static int64_t g_acc = 100;

        int64_t win_dot4_weights(int64_t x0, int64_t x1, int64_t x2, int64_t x3) {
            return x0 * WEIGHTS[0] + x1 * WEIGHTS[1] + x2 * WEIGHTS[2] + x3 * WEIGHTS[3];
        }

        int64_t win_sbox_acc(int64_t idx, int64_t delta) {
            int64_t s = (int64_t)(SBOX[idx & 7] & 0xFFFFULL);
            g_acc += delta;
            return s + g_acc;
        }
        """
        sbox = [
            0x13579BDF, 0x2468ACE0, 0x10203040, 0x50607080,
            0x0F1E2D3C, 0x4B5A6978, 0x8796A5B4, 0xC3D2E1F0,
        ]
        for opt in ("O0", "O1", "O2"):
            with self.subTest(opt=opt):
                pe_bytes = _compile_win64_c_to_pe(c_code, opt, pic=True)
                crate = lift_pe32plus_to_mom(pe_bytes, module_name=f"win_data_{opt}")
                self.assertEqual(crate.target, Target.X86_64Windows)
                self.assertEqual(
                    run_lifted_pe_function(crate, "win_dot4_weights", [2, 3, 4, 5]),
                    2 * 3 + 3 * (-5) + 4 * 7 + 5 * 11,
                )
                self.assertEqual(
                    run_lifted_pe_function(crate, "win_sbox_acc", [3, 17]),
                    (sbox[3] & 0xFFFF) + 117,
                )

    def test_pe32plus_pure_and_mixed_ordinal_only_exports_mom_and_native_parity(self) -> None:
        """Pure ordinal-only (num_names == 0) and mixed named+ordinal+unused-slot PE32+
        exports lift to deterministic `ordinal_<N>` names and match native host execution."""
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        # Two tiny Win64 functions:
        # fn0 @ 0x00: lea rax, [rcx + rdx]; ret        -> 48 8d 04 11 c3
        # fn1 @ 0x05: lea rax, [rcx + rdx*2 + 7]; ret  -> 48 8d 44 51 07 c3
        fn0 = bytes.fromhex("48 8d 04 11 c3")
        fn1 = bytes.fromhex("48 8d 44 51 07 c3")
        text = fn0 + fn1

        def _exec_native(pe_raw: bytes, entry: str, args: list[int]) -> int:
            elf_bytes = materialize_dropin_binary(pe_raw, entry, args, module_name="pe_ord_nat")
            with tempfile.TemporaryDirectory(prefix="pe-ord-nat-") as td:
                p = Path(td) / "prog"
                p.write_bytes(elf_bytes)
                p.chmod(0o755)
                proc = subprocess.run([str(p)], capture_output=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return struct.unpack("<q", proc.stdout)[0]

        # 1. Pure ordinal-only exports (num_names == 0) with unused zero-RVA slot at ordinal 2
        pe_pure = build_minimal_pe32plus(
            text,
            exports=None,
            ordinal_exports={1: 0, 2: None, 3: len(fn0)},
            entry_offset=0,
        )
        img_pure = parse_pe32plus(pe_pure)
        self.assertEqual([e.name for e in img_pure.exports], ["ordinal_1", "ordinal_3"])
        self.assertEqual([e.ordinal for e in img_pure.exports], [1, 3])
        crate_pure = lift_pe32plus_to_mom(pe_pure, module_name="pe_pure_ord")
        self.assertEqual(run_lifted_pe_function(crate_pure, "ordinal_1", [10, 25]), 35)
        self.assertEqual(run_lifted_pe_function(crate_pure, "ordinal_3", [10, 25]), 67)
        self.assertEqual(_exec_native(pe_pure, "ordinal_1", [10, 25]), 35)
        self.assertEqual(_exec_native(pe_pure, "ordinal_3", [10, 25]), 67)

        # 2. Mixed named + ordinal-only + unused zero-RVA slot
        pe_mixed = build_minimal_pe32plus(
            text,
            exports={"add_win64": 0},
            ordinal_exports={2: None, 3: len(fn0)},
            entry_offset=0,
        )
        img_mixed = parse_pe32plus(pe_mixed)
        self.assertEqual([e.name for e in img_mixed.exports], ["add_win64", "ordinal_3"])
        crate_mixed = lift_pe32plus_to_mom(pe_mixed, module_name="pe_mixed_ord")
        self.assertEqual(run_lifted_pe_function(crate_mixed, "add_win64", [4, 9]), 13)
        self.assertEqual(run_lifted_pe_function(crate_mixed, "ordinal_3", [4, 9]), 29)
        self.assertEqual(_exec_native(pe_mixed, "add_win64", [4, 9]), 13)
        self.assertEqual(_exec_native(pe_mixed, "ordinal_3", [4, 9]), 29)

    def test_pe32plus_ordinal_exports_fail_closed(self) -> None:
        """Forwarded ordinal-only exports, truncated/OOB AddressOfFunctions with num_names==0,
        and name collisions with ordinal_<N> must fail closed with PeLiftError."""
        fn0 = bytes.fromhex("48 8d 04 11 c3")

        # 1. Forwarded ordinal-only export (RVA pointing inside .edata directory)
        pe_fwd = bytearray(
            build_minimal_pe32plus(fn0, exports=None, ordinal_exports={1: 0}, entry_offset=0)
        )
        img = parse_pe32plus(bytes(pe_fwd))
        edata_sec = img.sections_by_name[".edata"]
        funcs_file_off = edata_sec.raw_offset + 40
        # Point ordinal #1 RVA inside .edata (export_rva + 44)
        struct.pack_into("<I", pe_fwd, funcs_file_off, edata_sec.virtual_address + 44)
        with self.assertRaisesRegex(PeLiftError, "Forwarded PE ordinal export #1"):
            parse_pe32plus(bytes(pe_fwd))

        # 2. Truncated AddressOfFunctions with num_names == 0
        pe_trunc = bytearray(
            build_minimal_pe32plus(fn0, exports=None, ordinal_exports={1: 0}, entry_offset=0)
        )
        img_t = parse_pe32plus(bytes(pe_trunc))
        exp_off = img_t.sections_by_name[".edata"].raw_offset
        # Inflate NumberOfFunctions to 1000 while keeping NumberOfNames == 0
        struct.pack_into("<I", pe_trunc, exp_off + 20, 1000)
        with self.assertRaisesRegex(PeLiftError, "AddressOfFunctions table truncated"):
            parse_pe32plus(bytes(pe_trunc))

        # 3. Out-of-bounds AddressOfFunctions RVA with num_names == 0
        pe_oob = bytearray(
            build_minimal_pe32plus(fn0, exports=None, ordinal_exports={1: 0}, entry_offset=0)
        )
        exp_off_oob = parse_pe32plus(bytes(pe_oob)).sections_by_name[".edata"].raw_offset
        struct.pack_into("<I", pe_oob, exp_off_oob + 28, 0x7FFF0000)
        with self.assertRaisesRegex(PeLiftError, "AddressOfFunctions RVA out of bounds"):
            parse_pe32plus(bytes(pe_oob))

        # 4. Named export colliding with synthetic ordinal_<N>
        pe_coll = build_minimal_pe32plus(
            fn0 + fn0,
            exports={"ordinal_2": 0},
            ordinal_exports={2: len(fn0)},
            entry_offset=0,
        )
        with self.assertRaisesRegex(PeLiftError, "collision with ordinal export 'ordinal_2'"):
            parse_pe32plus(pe_coll)

        # 5. Duplicate named export rejected
        pe_dup = bytearray(
            build_minimal_pe32plus(fn0 + fn0, exports={"a": 0, "b": len(fn0)}, entry_offset=0)
        )
        img_d = parse_pe32plus(bytes(pe_dup))
        edata_off = img_d.sections_by_name[".edata"].raw_offset
        # Point name[1] RVA to name[0] RVA so both decode to "a"
        names_off = edata_off + 40 + 2 * 4
        (name0_rva,) = struct.unpack_from("<I", pe_dup, names_off)
        struct.pack_into("<I", pe_dup, names_off + 4, name0_rva)
        with self.assertRaisesRegex(PeLiftError, "Duplicate PE export name 'a'"):
            parse_pe32plus(bytes(pe_dup))


if __name__ == "__main__":
    unittest.main()
