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
    def test_test_al_imm8_flags_and_rax_parity(self) -> None:
        """Compare PE TEST AL with CPU flags, the oracle and native materialization."""
        import ctypes
        import platform
        from ubeloer_primitives.self_compiler.mom.native_materialize import materialize_crate_to_elf64

        if platform.machine().lower() not in ("x86_64", "amd64") or not shutil.which("gcc"):
            self.skipTest("x86-64 and gcc required for hardware parity")
        values = (0, 1, 0x7F, 0x80, 0xFF, 0x1122334455667700,
                  0x1122334455667781, 0xFFFFFFFFFFFFFFFE)
        # SETZ AL, SETP CL, SETS DL, then pack ZF/PF/SF into bits 0/1/2.
        flags_code = bytes.fromhex(
            "0f 94 c0 0f 9a c1 0f 98 c2 0f b6 c0 0f b6 c9 0f b6 d2 "
            "d1 e1 c1 e2 02 09 c8 09 d0 c3"
        )
        mask64 = (1 << 64) - 1
        with tempfile.TemporaryDirectory(prefix="pe-test-al-") as td:
            root = Path(td)
            asm = [".text"]
            for imm in (0x00, 0x01, 0x80, 0xFF):
                for suffix, code in (("val", b"\xc3"), ("flags", flags_code)):
                    name = f"test_{imm:02x}_{suffix}"
                    raw = b"\x48\x89\xf8\xa8" + bytes([imm]) + code
                    asm.extend((f".globl {name}", f".type {name},@function", f"{name}:",
                                ".byte " + ",".join(hex(b) for b in raw), f".size {name},.-{name}"))
            asm.append('.section .note.GNU-stack,"",@progbits')
            (root / "hardware.S").write_text("\n".join(asm) + "\n")
            subprocess.run(["gcc", "-shared", "-fPIC", str(root / "hardware.S"),
                            "-o", str(root / "hardware.so")], check=True, capture_output=True)
            hardware = ctypes.CDLL(str(root / "hardware.so"))
            for imm in (0x00, 0x01, 0x80, 0xFF):
                val_code = b"\x48\x89\xc8\xa8" + bytes([imm]) + b"\xc3"
                flag_code = b"\x48\x89\xc8\xa8" + bytes([imm]) + flags_code
                pe = build_minimal_pe32plus(val_code + flag_code,
                                            exports={"value": 0, "flags": len(val_code)})
                crate = lift_pe32plus_to_mom(pe, module_name=f"test_al_{imm:02x}")
                for suffix, entry in (("val", "value"), ("flags", "flags")):
                    native = getattr(hardware, f"test_{imm:02x}_{suffix}")
                    native.argtypes = [ctypes.c_uint64]
                    native.restype = ctypes.c_uint64
                    fn = next(f for m in crate.modules for f in m.functions if f.name == entry)
                    tests = [m for m in fn.microops if m.kind.name == "TEST_R"]
                    self.assertEqual(len(tests), 1)
                    self.assertEqual(tests[0].operands[2].value, 8)
                    for value in values:
                        result = value & imm & 0xFF
                        flags = ((result == 0) | ((result.bit_count() % 2 == 0) << 1)
                                 | (bool(result & 0x80) << 2))
                        expected = (value & mask64) if entry == "value" else flags
                        with self.subTest(imm=imm, entry=entry, value=hex(value)):
                            self.assertEqual(native(value), expected)
                            self.assertEqual(run_lifted_pe_function(crate, entry, [value]) & mask64, expected)
                    for value in (0, 0x80, 0x1122334455667781):
                        expected = int(native(value))
                        elf = materialize_crate_to_elf64(crate, entry, [value])
                        exe = root / "materialized"
                        exe.write_bytes(elf)
                        exe.chmod(0o755)
                        proc = subprocess.run([str(exe)], capture_output=True, timeout=10, check=True)
                        self.assertEqual(proc.stdout, expected.to_bytes(8, "little"))

        from ubeloer_primitives.self_compiler.mom.elf_lifter import ElfLiftError, lift_function_bytes
        for raw in (b"\xa8", b"\x66\xa8\x01\xc3", b"\xf3\xa8\x01\xc3",
                    b"\xf2\xa8\x01\xc3", b"\xf0\xa8\x01\xc3"):
            with self.subTest(raw=raw.hex()), self.assertRaises(ElfLiftError):
                lift_function_bytes("bad", raw, 0, {}, {}, {}, target=Target.X86_64Windows)

    def test_test_eax_rax_imm32_flags_and_rax_parity(self) -> None:
        """Compare PE TEST widths and sign extension against the CPU and oracle."""
        import ctypes
        import platform
        from ubeloer_primitives.self_compiler.mom.native_materialize import materialize_crate_to_elf64

        if platform.machine().lower() not in ("x86_64", "amd64") or not shutil.which("gcc"):
            self.skipTest("x86-64 and gcc required for hardware parity")
        values = (0, 1, 0x80000000, 0x100000000, 0x8000000000000000,
                  0xFFFFFFFF00000000, 0x1122334455667788, 0xFFFFFFFFFFFFFFFF)
        immediates = (0, 1, 0x80000000, 0xFFFFFFFF, 0x12345678)
        flags_code = bytes.fromhex(
            "0f 94 c0 0f 9a c1 0f 98 c2 0f b6 c0 0f b6 c9 0f b6 d2 "
            "d1 e1 c1 e2 02 09 c8 09 d0 c3"
        )
        mask64 = (1 << 64) - 1
        with tempfile.TemporaryDirectory(prefix="pe-test-a9-") as td:
            root = Path(td)
            asm = [".text"]
            for width in (32, 64):
                for imm in immediates:
                    instruction = (b"\x48" if width == 64 else b"") + b"\xa9" + struct.pack("<I", imm)
                    for suffix, tail in (("val", b"\xc3"), ("flags", flags_code)):
                        name = f"test_{width}_{imm:08x}_{suffix}"
                        raw = b"\x48\x89\xf8" + instruction + tail
                        asm.extend((f".globl {name}", f".type {name},@function", f"{name}:",
                                    ".byte " + ",".join(hex(b) for b in raw), f".size {name},.-{name}"))
            asm.append('.section .note.GNU-stack,"",@progbits')
            (root / "hardware.S").write_text("\n".join(asm) + "\n")
            subprocess.run(["gcc", "-shared", "-fPIC", str(root / "hardware.S"),
                            "-o", str(root / "hardware.so")], check=True, capture_output=True)
            hardware = ctypes.CDLL(str(root / "hardware.so"))
            for width in (32, 64):
                for imm in immediates:
                    instruction = (b"\x48" if width == 64 else b"") + b"\xa9" + struct.pack("<I", imm)
                    val_code = b"\x48\x89\xc8" + instruction + b"\xc3"
                    flag_code = b"\x48\x89\xc8" + instruction + flags_code
                    pe = build_minimal_pe32plus(val_code + flag_code,
                                                exports={"value": 0, "flags": len(val_code)})
                    crate = lift_pe32plus_to_mom(pe, module_name=f"test_a9_{width}_{imm:08x}")
                    effective = imm
                    if width == 64 and imm & 0x80000000:
                        effective |= 0xFFFFFFFF00000000
                    for suffix, entry in (("val", "value"), ("flags", "flags")):
                        native = getattr(hardware, f"test_{width}_{imm:08x}_{suffix}")
                        native.argtypes = [ctypes.c_uint64]
                        native.restype = ctypes.c_uint64
                        fn = next(f for m in crate.modules for f in m.functions if f.name == entry)
                        tests = [m for m in fn.microops if m.kind.name == "TEST_R"]
                        self.assertEqual(len(tests), 1)
                        self.assertEqual(tests[0].operands[2].value, width)
                        for value in values:
                            result = value & effective & ((1 << width) - 1)
                            flags = ((result == 0) | (((result & 255).bit_count() % 2 == 0) << 1)
                                     | (bool(result & (1 << (width - 1))) << 2))
                            expected = (value & mask64) if entry == "value" else flags
                            with self.subTest(width=width, imm=hex(imm), entry=entry, value=hex(value)):
                                self.assertEqual(native(value), expected)
                                self.assertEqual(run_lifted_pe_function(crate, entry, [value]) & mask64, expected)
                        for value in (0, 0x80000000, 0x8000000000000000):
                            expected = int(native(value))
                            elf = materialize_crate_to_elf64(crate, entry, [value])
                            exe = root / "materialized"
                            exe.write_bytes(elf)
                            exe.chmod(0o755)
                            proc = subprocess.run([str(exe)], capture_output=True, timeout=10, check=True)
                            self.assertEqual(proc.stdout, expected.to_bytes(8, "little"))

        from ubeloer_primitives.self_compiler.mom.elf_lifter import ElfLiftError, lift_function_bytes
        for raw in (b"\xa9", b"\xa9\x11\x22\x33", b"\x48\xa9\x11\x22\x33",
                    b"\x66\x48\xa9\x01\x00\x00\x00\xc3",
                    b"\xf3\xa9\x01\x00\x00\x00\xc3", b"\xf2\xa9\x01\x00\x00\x00\xc3",
                    b"\xf0\xa9\x01\x00\x00\x00\xc3"):
            with self.subTest(raw=raw.hex()), self.assertRaises(ElfLiftError):
                lift_function_bytes("bad", raw, 0, {}, {}, {}, target=Target.X86_64Windows)

    def test_test_ax_imm16_flags_and_rax_parity(self) -> None:
        """Compare PE TEST AX against CPU flags and native materialization."""
        import ctypes
        import platform
        from ubeloer_primitives.self_compiler.mom.native_materialize import materialize_crate_to_elf64

        if platform.machine().lower() not in ("x86_64", "amd64") or not shutil.which("gcc"):
            self.skipTest("x86-64 and gcc required for hardware parity")
        values = (0, 1, 0x80, 0x8000, 0x10000, 0x1122334455668001,
                  0xFFFFFFFFFFFF0000, 0xFFFFFFFFFFFFFFFF)
        immediates = (0, 1, 0x8000, 0xFFFF, 0x1234)
        flags_code = bytes.fromhex(
            "0f 94 c0 0f 9a c1 0f 98 c2 0f b6 c0 0f b6 c9 0f b6 d2 "
            "d1 e1 c1 e2 02 09 c8 09 d0 c3"
        )
        mask64 = (1 << 64) - 1
        with tempfile.TemporaryDirectory(prefix="pe-test-ax-") as td:
            root = Path(td)
            asm = [".text"]
            for imm in immediates:
                instruction = bytes.fromhex("66 a9") + struct.pack("<H", imm)
                for suffix, tail in (("val", bytes.fromhex("c3")), ("flags", flags_code)):
                    name = f"test_ax_{imm:04x}_{suffix}"
                    raw = bytes.fromhex("48 89 f8") + instruction + tail
                    asm.extend((f".globl {name}", f".type {name},@function", f"{name}:",
                                ".byte " + ",".join(hex(b) for b in raw), f".size {name},.-{name}"))
            asm.append('.section .note.GNU-stack,"",@progbits')
            (root / "hardware.S").write_text("\n".join(asm) + "\n")
            subprocess.run(["gcc", "-shared", "-fPIC", str(root / "hardware.S"),
                            "-o", str(root / "hardware.so")], check=True, capture_output=True)
            hardware = ctypes.CDLL(str(root / "hardware.so"))
            for imm in immediates:
                instruction = bytes.fromhex("66 a9") + struct.pack("<H", imm)
                val_code = bytes.fromhex("48 89 c8") + instruction + bytes.fromhex("c3")
                flag_code = bytes.fromhex("48 89 c8") + instruction + flags_code
                pe = build_minimal_pe32plus(val_code + flag_code,
                                            exports={"value": 0, "flags": len(val_code)})
                crate = lift_pe32plus_to_mom(pe, module_name=f"test_ax_{imm:04x}")
                for suffix, entry in (("val", "value"), ("flags", "flags")):
                    native = getattr(hardware, f"test_ax_{imm:04x}_{suffix}")
                    native.argtypes = [ctypes.c_uint64]
                    native.restype = ctypes.c_uint64
                    fn = next(f for m in crate.modules for f in m.functions if f.name == entry)
                    tests = [m for m in fn.microops if m.kind.name == "TEST_R"]
                    self.assertEqual(len(tests), 1)
                    self.assertEqual(tests[0].operands[2].value, 16)
                    for value in values:
                        result = value & imm & 0xFFFF
                        flags = ((result == 0) | (((result & 255).bit_count() % 2 == 0) << 1)
                                 | (bool(result & 0x8000) << 2))
                        expected = (value & mask64) if entry == "value" else flags
                        with self.subTest(imm=hex(imm), entry=entry, value=hex(value)):
                            self.assertEqual(native(value), expected)
                            self.assertEqual(run_lifted_pe_function(crate, entry, [value]) & mask64, expected)
                    for value in (0, 0x8000, 0x1122334455668001):
                        expected = int(native(value))
                        exe = root / "materialized"
                        exe.write_bytes(materialize_crate_to_elf64(crate, entry, [value]))
                        exe.chmod(0o755)
                        proc = subprocess.run([str(exe)], capture_output=True, timeout=10, check=True)
                        self.assertEqual(proc.stdout, expected.to_bytes(8, "little"))

        from ubeloer_primitives.self_compiler.mom.elf_lifter import ElfLiftError, lift_function_bytes
        for raw in ("66 a9", "66 a9 01", "66 48 a9 01 00 00 00 c3",
                    "f3 66 a9 01 00 c3", "f2 66 a9 01 00 c3", "f0 66 a9 01 00 c3",
                    "66 66 a9 01 00 c3", "64 66 a9 01 00 c3", "65 66 a9 01 00 c3"):
            with self.subTest(raw=raw), self.assertRaises(ElfLiftError):
                lift_function_bytes("bad", bytes.fromhex(raw), 0, {}, {}, {}, target=Target.X86_64Windows)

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

    def test_pe32plus_rip_reloc_popcnt_rep_native_parity(self) -> None:
        """_synthesize_pe_rip_relocs must handle F3 POPCNT (direct RIP-rel memory and
        register forms) and REP string ops without halting subsequent RIP-relative
        .rdata/.data relocation synthesis."""
        import struct
        import subprocess
        import tempfile
        from pathlib import Path

        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        def _exec_native(pe_raw: bytes, entry: str, args: list[int]) -> int:
            elf_bytes = materialize_dropin_binary(pe_raw, entry, args, module_name="pe_rip_nat")
            with tempfile.TemporaryDirectory(prefix="pe-rip-nat-") as td:
                p = Path(td) / "prog"
                p.write_bytes(elf_bytes)
                p.chmod(0o755)
                proc = subprocess.run([str(p)], capture_output=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                return struct.unpack("<q", proc.stdout)[0]

        # .text = 0x1000, .edata = 0x2000, .rdata = 0x3000
        # .rdata[0:8]   = 0xF0F00F0F5555AAAA (32 set bits)
        # .rdata[8:12]  = 0x800000FF         (9 set bits)
        # .rdata[12:16] = 0
        # .rdata[16:24] = 1000               (constant addend)
        rdata = struct.pack("<QIIQ", 0xF0F00F0F5555AAAA, 0x800000FF, 0, 1000)
        text_rva = 0x1000
        rdata_rva = 0x3000

        def _disp(next_ip_off: int, rdata_off: int) -> bytes:
            return struct.pack("<i", (rdata_rva + rdata_off) - (text_rva + next_ip_off))

        # 1. Direct 64-bit RIP-relative POPCNT: popcnt rax, [rip + disp32]; ret
        # F3 48 0F B8 05 <disp32> C3  (next_ip = 9)
        code_pop64 = bytes.fromhex("f3 48 0f b8 05") + _disp(9, 0) + b"\xc3"
        pe_pop64 = build_minimal_pe32plus(code_pop64, exports={"pop64_mem": 0}, rdata_bytes=rdata)
        crate_pop64 = lift_pe32plus_to_mom(pe_pop64, module_name="pe_pop64")
        self.assertEqual(run_lifted_pe_function(crate_pop64, "pop64_mem", []), 32)
        self.assertEqual(_exec_native(pe_pop64, "pop64_mem", []), 32)

        # 2. Direct 32-bit RIP-relative POPCNT: popcnt eax, [rip + disp32]; ret
        # F3 0F B8 05 <disp32> C3  (next_ip = 8)
        code_pop32 = bytes.fromhex("f3 0f b8 05") + _disp(8, 8) + b"\xc3"
        pe_pop32 = build_minimal_pe32plus(code_pop32, exports={"pop32_mem": 0}, rdata_bytes=rdata)
        crate_pop32 = lift_pe32plus_to_mom(pe_pop32, module_name="pe_pop32")
        self.assertEqual(run_lifted_pe_function(crate_pop32, "pop32_mem", []), 9)
        self.assertEqual(_exec_native(pe_pop32, "pop32_mem", []), 9)

        # 3. Register POPCNT followed by RIP-relative .rdata add:
        # popcnt rax, rcx (5B: F3 48 0F B8 C1)
        # add rax, [rip + disp32] (7B: 48 03 05 <disp32>, next_ip = 12)
        # ret (C3)
        code_pop_then_rip = (
            bytes.fromhex("f3 48 0f b8 c1")
            + bytes.fromhex("48 03 05")
            + _disp(12, 16)
            + b"\xc3"
        )
        pe_pop_then = build_minimal_pe32plus(
            code_pop_then_rip, exports={"pop_then_add": 0}, rdata_bytes=rdata
        )
        crate_pop_then = lift_pe32plus_to_mom(pe_pop_then, module_name="pe_pop_then")
        self.assertEqual(run_lifted_pe_function(crate_pop_then, "pop_then_add", [0xFF0F]), 1012)
        self.assertEqual(_exec_native(pe_pop_then, "pop_then_add", [0xFF0F]), 1012)

        # 4. REP STOSB followed by RIP-relative .rdata add:
        # push rdi (57)
        # sub rsp, 16 (48 83 ec 10)
        # mov rdi, rsp (48 89 e7)
        # mov rax, rcx (48 89 c8)        ; fill byte in AL
        # mov ecx, 8 (b9 08 00 00 00)    ; count = 8
        # rep stosb (f3 aa)
        # movzx eax, byte ptr [rsp+7] (0f b6 44 24 07)
        # add rax, [rip + disp32] (48 03 05 <disp32>)
        # add rsp, 16 (48 83 c4 10)
        # pop rdi (5f)
        # ret (c3)
        prefix_rep = bytes.fromhex(
            "57 48 83 ec 10 48 89 e7 48 89 c8 b9 08 00 00 00 f3 aa 0f b6 44 24 07"
        )
        next_ip_rep = len(prefix_rep) + 7
        code_rep_then_rip = (
            prefix_rep
            + bytes.fromhex("48 03 05")
            + _disp(next_ip_rep, 16)
            + bytes.fromhex("48 83 c4 10 5f c3")
        )
        pe_rep = build_minimal_pe32plus(
            code_rep_then_rip, exports={"rep_then_add": 0}, rdata_bytes=rdata
        )
        crate_rep = lift_pe32plus_to_mom(pe_rep, module_name="pe_rep_then")
        self.assertEqual(run_lifted_pe_function(crate_rep, "rep_then_add", [0x2A]), 1042)
        self.assertEqual(_exec_native(pe_rep, "rep_then_add", [0x2A]), 1042)

        # 5. REP MOVSB followed by RIP-relative .rdata add:
        # Copies 8 bytes from [rsp+8] to [rsp] via rep movsb, then reads [rsp+0] and adds .rdata[16:24]
        # push rsi (56); push rdi (57); sub rsp, 16 (48 83 ec 10)
        # mov qword ptr [rsp+8], rcx (48 89 4c 24 08)
        # lea rsi, [rsp+8] (48 8d 74 24 08)
        # mov rdi, rsp (48 89 e7)
        # mov ecx, 8 (b9 08 00 00 00)
        # rep movsb (f3 a4)
        # mov rax, qword ptr [rsp] (48 8b 04 24)
        # add rax, [rip + disp32] (48 03 05 <disp32>)
        # add rsp, 16 (48 83 c4 10); pop rdi (5f); pop rsi (5e); ret (c3)
        prefix_movs = bytes.fromhex(
            "56 57 48 83 ec 10 48 89 4c 24 08 48 8d 74 24 08 48 89 e7 b9 08 00 00 00 f3 a4 48 8b 04 24"
        )
        next_ip_movs = len(prefix_movs) + 7
        code_movs_then_rip = (
            prefix_movs
            + bytes.fromhex("48 03 05")
            + _disp(next_ip_movs, 16)
            + bytes.fromhex("48 83 c4 10 5f 5e c3")
        )
        pe_movs = build_minimal_pe32plus(
            code_movs_then_rip, exports={"movs_then_add": 0}, rdata_bytes=rdata
        )
        crate_movs = lift_pe32plus_to_mom(pe_movs, module_name="pe_movs_then")
        self.assertEqual(run_lifted_pe_function(crate_movs, "movs_then_add", [77]), 1077)
        self.assertEqual(_exec_native(pe_movs, "movs_then_add", [77]), 1077)

    def test_pe32plus_rip_reloc_popcnt_fail_closed(self) -> None:
        """Unmapped RIP-relative POPCNT targets and non-F3 / 66 / F2 / LOCK 0F B8 forms
        must remain fail-closed."""
        import struct

        rdata = struct.pack("<Q", 0xDEADBEEFCAFEBABE)
        text_rva = 0x1000
        rdata_rva = 0x3000

        def _disp(next_ip_off: int, target_rva: int) -> bytes:
            return struct.pack("<i", target_rva - (text_rva + next_ip_off))

        # 1. Valid F3 POPCNT targeting an unmapped RVA (0x9000) -> fail closed
        code_unmapped = bytes.fromhex("f3 48 0f b8 05") + _disp(9, 0x9000) + b"\xc3"
        pe_unmapped = build_minimal_pe32plus(
            code_unmapped, exports={"pop_unmapped": 0}, rdata_bytes=rdata
        )
        with self.assertRaises(PeLiftError):
            lift_pe32plus_to_mom(pe_unmapped, module_name="pe_pop_unmapped")

        # 2. Invalid 0F B8 prefix variants targeting mapped .rdata -> all fail closed
        bad_variants = [
            ("no_f3", bytes.fromhex("48 0f b8 05") + _disp(8, rdata_rva) + b"\xc3"),
            ("f2_prefix", bytes.fromhex("f2 48 0f b8 05") + _disp(9, rdata_rva) + b"\xc3"),
            ("66_f3_prefix", bytes.fromhex("66 f3 0f b8 05") + _disp(9, rdata_rva) + b"\xc3"),
            ("lock_f3_prefix", bytes.fromhex("f0 f3 48 0f b8 05") + _disp(10, rdata_rva) + b"\xc3"),
        ]
        for label, code in bad_variants:
            with self.subTest(variant=label):
                pe_bad = build_minimal_pe32plus(code, exports={label: 0}, rdata_bytes=rdata)
                with self.assertRaises(PeLiftError):
                    lift_pe32plus_to_mom(pe_bad, module_name=f"pe_{label}")

    def test_pe32plus_gcc_msabi_popcnt_with_rdata_table_parity(self) -> None:
        """Real GCC -mabi=ms -O2 -mpopcnt Win64 code combining POPCNT and RIP-relative
        .rdata table access wrapped in PE32+ matches interpreter and native execution."""
        import shutil
        import struct
        import subprocess
        import tempfile
        from pathlib import Path

        from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        gcc = shutil.which("gcc")
        if gcc is None:
            self.skipTest("gcc not installed")

        c_src = """
#include <stdint.h>

static const uint64_t WEIGHTS[4] = {100ULL, 200ULL, 300ULL, 400ULL};

__attribute__((ms_abi)) uint64_t pop_weight(uint64_t x, uint64_t idx) {
    uint64_t bits = (uint64_t)__builtin_popcountll(x);
    return bits + WEIGHTS[idx & 3ULL];
}
"""
        with tempfile.TemporaryDirectory(prefix="pe-msabi-popcnt-") as td:
            td_path = Path(td)
            src_p = td_path / "pop_weight.c"
            obj_p = td_path / "pop_weight.o"
            src_p.write_text(c_src, encoding="utf-8")
            proc = subprocess.run(
                [
                    gcc,
                    "-O2",
                    "-mpopcnt",
                    "-fno-asynchronous-unwind-tables",
                    "-fno-stack-protector",
                    "-fcf-protection=none",
                    "-c",
                    str(src_p),
                    "-o",
                    str(obj_p),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            elf = parse_elf64(obj_p.read_bytes())
            text_sec = elf.sections_by_name[".text"]
            text_bytes = bytearray(text_sec.data)
            self.assertIn(b"\x0f\xb8", text_bytes, "expected GCC -mpopcnt to emit POPCNT (0F B8)")
            rodata_sec = next(
                s for name, s in elf.sections_by_name.items() if name.startswith(".rodata")
            )
            rdata_bytes = rodata_sec.data
            # Patch .rela.text PC32 relocs targeting rodata into PE32+ .rdata RVA (0x3000)
            text_rva = 0x1000
            rdata_rva = 0x3000
            patched = 0
            for rel in elf.relocs_by_section.get(text_sec.index, []):
                sym = elf.symbols[rel.r_sym]
                if sym.st_shndx == rodata_sec.index:
                    disp = (rdata_rva + sym.st_value + rel.r_addend) - (text_rva + rel.r_offset)
                    struct.pack_into("<i", text_bytes, rel.r_offset, disp)
                    patched += 1
            self.assertGreater(patched, 0, "expected at least one .rodata relocation to patch")
            pe_bytes = build_minimal_pe32plus(
                bytes(text_bytes),
                exports={"pop_weight": 0},
                rdata_bytes=rdata_bytes,
            )
            crate = lift_pe32plus_to_mom(pe_bytes, module_name="pe_gcc_popcnt")
            for x, idx, expected in [
                (0, 0, 100),
                (0xFF, 1, 208),
                (0xF0F00F0F5555AAAA, 3, 432),
            ]:
                with self.subTest(x=hex(x), idx=idx):
                    interp_res = run_lifted_pe_function(crate, "pop_weight", [x, idx])
                    self.assertEqual(interp_res, expected)
                    elf_bytes = materialize_dropin_binary(
                        pe_bytes, "pop_weight", [x, idx], module_name="pe_gcc_popcnt_nat"
                    )
                    exe_p = td_path / f"pop_{idx}"
                    exe_p.write_bytes(elf_bytes)
                    exe_p.chmod(0o755)
                    run_proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(run_proc.returncode, 0, run_proc.stderr)
                    self.assertEqual(struct.unpack("<Q", run_proc.stdout)[0], expected)

    def test_pe32plus_section_overlap_and_export_section_bounds_fail_closed(self) -> None:
        """Overlapping section RVAs, zero-RVA non-empty sections, section-overflowing
        export tables, and export names bleeding past .edata raw_size must fail closed."""
        import struct

        fn0 = bytes.fromhex("48 8d 04 11 c3")
        rdata = b"AAAA\x00" + b"\x00" * 507  # 512 bytes with NULs right after .edata in file
        base_pe = build_minimal_pe32plus(fn0, exports={"add_fn": 0}, rdata_bytes=rdata)
        img = parse_pe32plus(base_pe)
        e_lfanew = struct.unpack_from("<I", base_pe, 0x3C)[0]
        opt_size = struct.unpack_from("<H", base_pe, e_lfanew + 20)[0]
        sec_table_off = e_lfanew + 24 + opt_size
        edata_sec = img.sections_by_name[".edata"]
        rdata_sec = img.sections_by_name[".rdata"]

        # 1. Overlapping section virtual ranges (.rdata VirtualAddress set to .text RVA 0x1000)
        pe_ov = bytearray(base_pe)
        rdata_hdr = sec_table_off + rdata_sec.index * 40
        struct.pack_into("<I", pe_ov, rdata_hdr + 12, img.sections_by_name[".text"].virtual_address)
        with self.assertRaisesRegex(PeLiftError, "Overlapping PE32\\+ section virtual ranges"):
            parse_pe32plus(bytes(pe_ov))

        # 2. Zero VirtualAddress on non-empty .rdata section
        pe_zero = bytearray(base_pe)
        struct.pack_into("<I", pe_zero, rdata_hdr + 12, 0)
        with self.assertRaisesRegex(PeLiftError, "zero VirtualAddress"):
            parse_pe32plus(bytes(pe_zero))

        # 3. AddressOfFunctions overflows .edata raw_size while still fitting in total file size
        pe_f_ov = bytearray(base_pe)
        edata_hdr = sec_table_off + edata_sec.index * 40
        # Shrink .edata raw_size to 42 bytes (header=40, leaving only 2 bytes for 4-byte funcs table)
        struct.pack_into("<I", pe_f_ov, edata_hdr + 16, 42)
        with self.assertRaisesRegex(PeLiftError, "AddressOfFunctions table truncated"):
            parse_pe32plus(bytes(pe_f_ov))

        # 4. AddressOfNameOrdinals overflows .edata raw_size while still fitting in total file size
        pe_n_ov = bytearray(base_pe)
        # Header=40, funcs=4 (44), names=4 (48), ords starts at 48 -> raw_size=49 truncates 2-byte ords table
        struct.pack_into("<I", pe_n_ov, edata_hdr + 16, 49)
        with self.assertRaisesRegex(PeLiftError, "Export directory sub-table truncated"):
            parse_pe32plus(bytes(pe_n_ov))

        # 5. Unterminated export name bleeding past .edata raw_size into .rdata (which has NULs)
        pe_str = bytearray(base_pe)
        names_off = edata_sec.raw_offset + 44
        (fn_name_rva,) = struct.unpack_from("<I", pe_str, names_off)
        fn_name_rel = fn_name_rva - edata_sec.virtual_address
        # Set .edata raw_size right inside "add_fn" (before its NUL terminator) so NUL is only past raw_size
        struct.pack_into("<I", pe_str, edata_hdr + 16, fn_name_rel + 3)
        with self.assertRaisesRegex(PeLiftError, "exceeds section '\\.edata' raw bounds"):
            parse_pe32plus(bytes(pe_str))

    def test_pe32plus_inter_function_e9_tail_call_with_pdata_native_parity(self) -> None:
        """End-to-end PE32+ inter-function E9 tail call with .pdata bounds matches
        MicroopInterpreter and native_dropin ELF64 execution."""
        import struct
        import subprocess
        import tempfile
        from pathlib import Path

        from ubeloer_primitives.self_compiler.mom.microop import MicroopKind
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        # entry_tail @ 0x00: add rcx, 10 (48 83 c1 0a); jmp rel32 helper (e9 <disp32>) -> 9 bytes
        # helper     @ 0x20: lea rax, [rcx + rdx*2 + 5] (48 8d 44 51 05); ret (c3) -> 6 bytes
        helper_off = 0x20
        disp = helper_off - 9
        entry_code = bytes.fromhex("48 83 c1 0a e9") + struct.pack("<i", disp)
        helper_code = bytes.fromhex("48 8d 44 51 05 c3")
        text = entry_code + b"\xcc" * (helper_off - len(entry_code)) + helper_code

        pe_bytes = build_minimal_pe32plus(
            text,
            exports={"entry_tail": 0, "helper": helper_off},
            entry_offset=0,
            pdata_entries=[(0, len(entry_code)), (helper_off, helper_off + len(helper_code))],
        )
        crate = lift_pe32plus_to_mom(pe_bytes, module_name="pe_tail")
        entry_fn = next(fn for fn in crate.modules[0].functions if fn.name == "entry_tail")
        kinds = [op.kind for op in entry_fn.microops]
        self.assertIn(MicroopKind.CALL_DIRECT, kinds)
        self.assertEqual(kinds[-1], MicroopKind.RET)

        with tempfile.TemporaryDirectory(prefix="pe-tail-nat-") as td:
            td_path = Path(td)
            for idx, (a, b) in enumerate([(7, 11), (0, 0), (-100, 3), (1234, -50)]):
                expected = (a + 10) + b * 2 + 5
                with self.subTest(a=a, b=b):
                    interp_res = run_lifted_pe_function(crate, "entry_tail", [a, b])
                    self.assertEqual(interp_res, expected)
                    elf_bytes = materialize_dropin_binary(
                        pe_bytes, "entry_tail", [a, b], module_name="pe_tail_nat"
                    )
                    exe_p = td_path / f"tail_{idx}"
                    exe_p.write_bytes(elf_bytes)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

    def test_pe32plus_dir64_multiblock_and_bss_target_native_parity(self) -> None:
        """Multi-block .reloc with IMAGE_REL_BASED_ABSOLUTE padding and DIR64 pointers
        targeting .bss (NOBITS) and .rdata match interpreter and native ELF64 execution."""
        import struct
        import subprocess
        import tempfile
        from pathlib import Path

        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        image_base = 0x140000000
        text_rva = 0x1000
        rdata_rva = 0x3000  # .text=0x1000, .edata=0x2000, .rdata=0x3000
        data_rva = 0x4000
        bss_rva = 0x5000

        # .rdata[0:8]  = ptr -> .bss[0:8] (0x5000)
        # .rdata[8:16] = constant 400
        rdata = struct.pack("<QQ", image_base + bss_rva, 400)
        # .data[0:8]   = ptr -> .rdata[8:16] (0x3008)
        data = struct.pack("<Q", image_base + rdata_rva + 8)

        # reloc_bss_sum(rcx):
        #   mov rax, [rip + rdata_rva]   (7B: 48 8b 05 <disp>, next_ip=7)   -> rax = &bss[0]
        #   add rcx, [rax]               (3B: 48 03 08)                     -> rcx = a + 0 (verifies NOBITS zero-init)
        #   mov [rax], rcx               (3B: 48 89 08)                     -> bss[0] = a
        #   mov rdx, [rax]               (3B: 48 8b 10)                     -> rdx = a
        #   mov r8,  [rip + data_rva]    (7B: 4c 8b 05 <disp>, next_ip=23)  -> r8 = &rdata[8]
        #   mov rax, [r8]                (3B: 49 8b 00)                     -> rax = 400
        #   add rax, rdx                 (3B: 48 01 d0)                     -> rax = a + 400
        #   ret                          (1B: c3)
        disp1 = struct.pack("<i", rdata_rva - (text_rva + 7))
        disp2 = struct.pack("<i", data_rva - (text_rva + 23))
        code = (
            bytes.fromhex("48 8b 05") + disp1
            + bytes.fromhex("48 03 08 48 89 08 48 8b 10")
            + bytes.fromhex("4c 8b 05") + disp2
            + bytes.fromhex("49 8b 00 48 01 d0 c3")
        )
        pe_bytes = build_minimal_pe32plus(
            code,
            exports={"reloc_bss_sum": 0},
            rdata_bytes=rdata,
            data_bytes=data,
            bss_size=32,
            reloc_dir64_rvas=[rdata_rva, data_rva],
        )
        img = parse_pe32plus(pe_bytes)
        self.assertEqual(img.dir64_relocs, [rdata_rva, data_rva])
        crate = lift_pe32plus_to_mom(pe_bytes, module_name="pe_dir64_bss")

        with tempfile.TemporaryDirectory(prefix="pe-dir64-bss-") as td:
            td_path = Path(td)
            for idx, arg in enumerate([0, 42, -100]):
                expected = arg + 400
                with self.subTest(arg=arg):
                    self.assertEqual(run_lifted_pe_function(crate, "reloc_bss_sum", [arg]), expected)
                    elf_bytes = materialize_dropin_binary(
                        pe_bytes, "reloc_bss_sum", [arg], module_name="pe_dir64_bss_nat"
                    )
                    exe_p = td_path / f"bss_{idx}"
                    exe_p.write_bytes(elf_bytes)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

    def test_pe32plus_dir64_overlap_straddle_and_text_target_fail_closed(self) -> None:
        """Duplicate/overlapping DIR64 slots, section-straddling DIR64 slots, and DIR64
        relocations targeting .text must fail closed with PeLiftError."""
        import struct

        image_base = 0x140000000
        text_rva = 0x1000
        rdata_rva = 0x3000
        fn0 = bytes.fromhex("48 89 c8 c3")  # mov rax, rcx; ret
        rdata = struct.pack("<QQ", image_base + rdata_rva + 8, 99)

        # 1. Duplicate DIR64 slot RVA
        pe_dup = build_minimal_pe32plus(
            fn0, exports={"f": 0}, rdata_bytes=rdata, reloc_dir64_rvas=[rdata_rva, rdata_rva]
        )
        with self.assertRaisesRegex(PeLiftError, "Overlapping PE32\\+ base relocations DIR64 slots"):
            lift_pe32plus_to_mom(pe_dup, module_name="pe_dir64_dup")

        # 2. 4-byte-overlapping DIR64 slots [0x3000, 0x3008) and [0x3004, 0x300C)
        pe_ov = build_minimal_pe32plus(
            fn0, exports={"f": 0}, rdata_bytes=rdata, reloc_dir64_rvas=[rdata_rva, rdata_rva + 4]
        )
        with self.assertRaisesRegex(PeLiftError, "Overlapping PE32\\+ base relocations DIR64 slots"):
            lift_pe32plus_to_mom(pe_ov, module_name="pe_dir64_ov")

        # 3. DIR64 slot straddling end of 0x200-byte .rdata ([0x31FC, 0x3204) overflows [0x3000, 0x3200))
        pe_straddle = build_minimal_pe32plus(
            fn0, exports={"f": 0}, rdata_bytes=rdata, reloc_dir64_rvas=[rdata_rva + 0x1FC]
        )
        with self.assertRaisesRegex(PeLiftError, "outside mapped data sections"):
            lift_pe32plus_to_mom(pe_straddle, module_name="pe_dir64_straddle")

        # 4. DIR64 pointer targeting .text (code pointer, outside mapped data sections)
        rdata_text_ptr = struct.pack("<QQ", image_base + text_rva, 0)
        pe_text_ptr = build_minimal_pe32plus(
            fn0, exports={"f": 0}, rdata_bytes=rdata_text_ptr, reloc_dir64_rvas=[rdata_rva]
        )
        with self.assertRaisesRegex(PeLiftError, "target RVA 0x1000 is outside mapped data sections"):
            lift_pe32plus_to_mom(pe_text_ptr, module_name="pe_dir64_text")

    def test_pe32plus_aliased_exports_self_loop_rip_reloc_and_win64_stack_args_parity(self) -> None:
        """Aliased PE32+ exports (both single-slot num_names > num_funcs and multi-slot same-RVA)
        deduplicate RIP-relative relocations, lower alias E9 self-jumps to local BR (not sibling
        CALL_DIRECT), preserve Win64 5th stack arg, and match interpreter + native ELF64 parity."""
        import struct
        import subprocess
        import tempfile
        from pathlib import Path
        from unittest import mock

        from ubeloer_primitives.self_compiler.mom import pe_lifter as pe_mod
        from ubeloer_primitives.self_compiler.mom.microop import MicroopKind
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        text_rva = 0x1000
        rdata_rva = 0x3000  # .text=0x1000, .edata=0x2000, .rdata=0x3000
        rdata = struct.pack("<Q", 1000)

        # Win64 5-arg function with E9 self-loop to offset 0 + RIP-rel .rdata load + [rsp+40] stack arg:
        #   0: test rcx, rcx               (48 85 c9)
        #   3: jle +12 -> 17               (7e 0c)
        #   5: add rdx, r8                 (4c 01 c2)
        #   8: sub rcx, 1                  (48 83 e9 01)
        #  12: jmp -17 -> 0                (e9 ef ff ff ff)
        #  17: mov rax, [rip + disp32]     (48 8b 05 <disp32>, next_ip=24)
        #  24: add rax, rdx                (48 01 d0)
        #  27: add rax, r9                 (4c 01 c8)
        #  30: add rax, [rsp+0x28]         (48 03 44 24 28)
        #  35: ret                         (c3)
        disp = struct.pack("<i", rdata_rva - (text_rva + 24))
        loop_code = (
            bytes.fromhex("48 85 c9 7e 0c 4c 01 c2 48 83 e9 01 e9 ef ff ff ff")
            + bytes.fromhex("48 8b 05") + disp
            + bytes.fromhex("48 01 d0 4c 01 c8 48 03 44 24 28 c3")
        )
        self.assertEqual(len(loop_code), 36)

        # 1. Single-slot alias: num_funcs=1, num_names=2, both names point to ordinal slot 0.
        base_pe = bytearray(
            build_minimal_pe32plus(
                loop_code,
                exports={"alpha_loop": 0, "zeta_loop": 0},
                rdata_bytes=rdata,
            )
        )
        base_img = parse_pe32plus(bytes(base_pe))
        edata_sec = base_img.sections_by_name[".edata"]
        edata_off = edata_sec.raw_offset
        addr_ords_rva = struct.unpack_from("<I", base_pe, edata_off + 36)[0]
        ords_off = edata_off + (addr_ords_rva - edata_sec.virtual_address)
        struct.pack_into("<I", base_pe, edata_off + 20, 1)  # NumberOfFunctions = 1 < NumberOfNames = 2
        struct.pack_into("<HH", base_pe, ords_off, 0, 0)    # both names map to ordinal slot 0
        single_slot_pe = bytes(base_pe)

        parsed = parse_pe32plus(single_slot_pe)
        self.assertEqual([(e.name, e.ordinal, e.rva) for e in parsed.exports], [
            ("alpha_loop", 1, text_rva),
            ("zeta_loop", 1, text_rva),
        ])

        with mock.patch.object(
            pe_mod, "_synthesize_pe_rip_relocs", wraps=pe_mod._synthesize_pe_rip_relocs
        ) as spy_relocs:
            crate = lift_pe32plus_to_mom(single_slot_pe, module_name="pe_alias_single")
        self.assertEqual(spy_relocs.call_count, 1)

        fns_by_name = {fn.name: fn for fn in crate.modules[0].functions}
        self.assertEqual(sorted(fns_by_name.keys()), ["alpha_loop", "zeta_loop"])
        for alias_name in ("alpha_loop", "zeta_loop"):
            call_ops = [op for op in fns_by_name[alias_name].microops if op.kind == MicroopKind.CALL_DIRECT]
            self.assertEqual(call_ops, [], f"Alias {alias_name} emitted spurious CALL_DIRECT on self-loop")

        with tempfile.TemporaryDirectory(prefix="pe-alias-nat-") as td:
            td_path = Path(td)
            cases = [
                (0, 10, 7, 3, 5),
                (5, 10, 7, 3, 5),
                (50, -20, 3, 11, 42),
            ]
            for cidx, args in enumerate(cases):
                n, acc, step, bias, stack_bonus = args
                expected = 1000 + acc + n * step + bias + stack_bonus
                for alias_name in ("alpha_loop", "zeta_loop"):
                    with self.subTest(alias=alias_name, args=args):
                        self.assertEqual(run_lifted_pe_function(crate, alias_name, list(args)), expected)
                        elf_bytes = materialize_dropin_binary(
                            single_slot_pe, alias_name, list(args), module_name="pe_alias_nat"
                        )
                        exe_p = td_path / f"{alias_name}_{cidx}"
                        exe_p.write_bytes(elf_bytes)
                        exe_p.chmod(0o755)
                        proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                        self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

            # 2. Multi-slot alias + external caller E8 direct call resolves deterministically to canonical fn_id=0.
            # caller(rcx, rdx): call alpha_alias (off 0); ret
            # alpha_alias / beta_alias at off 0: mov rax, rcx; add rax, rdx; ret (7 bytes: 48 89 c8 48 01 d0 c3)
            # pad to off 16; caller at off 16: e8 eb ff ff ff c3 (next_ip=21, 21-21=0)
            fn_body = bytes.fromhex("48 89 c8 48 01 d0 c3")
            caller_code = bytes.fromhex("e8 eb ff ff ff c3")
            multi_text = fn_body + b"\xcc" * (16 - len(fn_body)) + caller_code
            multi_pe = build_minimal_pe32plus(
                multi_text,
                exports={"alpha_alias": 0, "beta_alias": 0, "caller": 16},
            )
            multi_crate = lift_pe32plus_to_mom(multi_pe, module_name="pe_alias_multi")
            multi_fns = {fn.name: fn for fn in multi_crate.modules[0].functions}
            caller_calls = [op for op in multi_fns["caller"].microops if op.kind == MicroopKind.CALL_DIRECT]
            self.assertEqual(len(caller_calls), 1)
            self.assertEqual(caller_calls[0].operands[0].value, 0)  # canonical first sorted alias ("alpha_alias")
            for entry_name in ("alpha_alias", "beta_alias", "caller"):
                with self.subTest(multi_entry=entry_name):
                    self.assertEqual(run_lifted_pe_function(multi_crate, entry_name, [19, 23]), 42)
                    elf_bytes = materialize_dropin_binary(
                        multi_pe, entry_name, [19, 23], module_name="pe_alias_multi_nat"
                    )
                    exe_p = td_path / f"multi_{entry_name}"
                    exe_p.write_bytes(elf_bytes)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], 42)

    def test_pe32plus_aliased_exports_and_named_zero_rva_fail_closed(self) -> None:
        """Named zero-RVA exports, zero-function/nonzero-name counts, excessive name counts,
        duplicate alias names, out-of-range ordinals, and forwarded aliases fail closed,
        while ordinal-only empty slots remain skipped."""
        import struct

        fn0 = bytes.fromhex("48 89 c8 c3")  # mov rax, rcx; ret
        pe_base = build_minimal_pe32plus(
            fn0,
            exports={"a_fn": 0, "b_fn": 0},
            ordinal_exports={3: None},  # empty ordinal-only slot (fn_rva == 0) must still skip cleanly
        )
        ok_img = parse_pe32plus(pe_base)
        self.assertEqual([e.name for e in ok_img.exports], ["a_fn", "b_fn"])
        edata_sec = ok_img.sections_by_name[".edata"]
        edata_off = edata_sec.raw_offset
        addr_funcs_rva, addr_names_rva, addr_ords_rva = struct.unpack_from("<III", pe_base, edata_off + 28)
        funcs_off = edata_off + (addr_funcs_rva - edata_sec.virtual_address)
        names_off = edata_off + (addr_names_rva - edata_sec.virtual_address)
        ords_off = edata_off + (addr_ords_rva - edata_sec.virtual_address)

        # 1. Named export resolving to fn_rva == 0 fails closed
        pe_zero_named = bytearray(pe_base)
        struct.pack_into("<I", pe_zero_named, funcs_off, 0)
        with self.assertRaisesRegex(PeLiftError, "Zero RVA for named PE export 'a_fn'"):
            parse_pe32plus(bytes(pe_zero_named))

        # 2. num_funcs == 0 with num_names > 0 fails closed
        pe_zero_funcs = bytearray(pe_base)
        struct.pack_into("<II", pe_zero_funcs, edata_off + 20, 0, 1)
        with self.assertRaisesRegex(PeLiftError, "Invalid export table counts"):
            parse_pe32plus(bytes(pe_zero_funcs))

        # 3. num_names > _MAX_EXPORTS fails closed
        pe_too_many_names = bytearray(pe_base)
        struct.pack_into("<I", pe_too_many_names, edata_off + 24, 65537)
        with self.assertRaisesRegex(PeLiftError, "Invalid export table counts"):
            parse_pe32plus(bytes(pe_too_many_names))

        # 4. Duplicate identical export names on aliased ordinal slot fail closed
        pe_dup_name = bytearray(pe_base)
        first_name_rva = struct.unpack_from("<I", pe_dup_name, names_off)[0]
        struct.pack_into("<I", pe_dup_name, names_off + 4, first_name_rva)
        struct.pack_into("<I", pe_dup_name, edata_off + 20, 1)
        struct.pack_into("<HH", pe_dup_name, ords_off, 0, 0)
        with self.assertRaisesRegex(PeLiftError, "Duplicate PE export name 'a_fn'"):
            parse_pe32plus(bytes(pe_dup_name))

        # 5. Out-of-range ordinal index on aliased table fails closed
        pe_oob_ord = bytearray(pe_base)
        struct.pack_into("<I", pe_oob_ord, edata_off + 20, 1)
        struct.pack_into("<HH", pe_oob_ord, ords_off, 0, 1)
        with self.assertRaisesRegex(PeLiftError, "Export ordinal index 1 out of range"):
            parse_pe32plus(bytes(pe_oob_ord))

        # 6. Forwarded aliased export fails closed
        pe_fwd_alias = bytearray(pe_base)
        struct.pack_into("<I", pe_fwd_alias, edata_off + 20, 1)
        struct.pack_into("<HH", pe_fwd_alias, ords_off, 0, 0)
        struct.pack_into("<I", pe_fwd_alias, funcs_off, edata_sec.virtual_address + 40)
        with self.assertRaisesRegex(PeLiftError, "Forwarded PE export"):
            parse_pe32plus(bytes(pe_fwd_alias))

    def test_pe32plus_non_text_sole_executable_section_native_parity(self) -> None:
        """A valid PE32+ image whose sole executable section is named '.code' (not '.text')
        lifts and matches interpreter + native ELF64 execution."""
        import struct
        import subprocess
        import tempfile
        from pathlib import Path

        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        text_rva = 0x1000
        rdata_rva = 0x3000  # .code=0x1000, .edata=0x2000, .rdata=0x3000
        rdata = struct.pack("<Q", 777)
        # mov rax, [rip + disp32]; add rax, rcx; ret
        disp = struct.pack("<i", rdata_rva - (text_rva + 7))
        code = bytes.fromhex("48 8b 05") + disp + bytes.fromhex("48 01 c8 c3")
        pe_buf = bytearray(build_minimal_pe32plus(code, exports={"add_const": 0}, rdata_bytes=rdata))

        # Locate section table and rename ".text" -> ".code"
        pe_off = struct.unpack_from("<I", pe_buf, 0x3C)[0]
        opt_size = struct.unpack_from("<H", pe_buf, pe_off + 20)[0]
        sec_table_off = pe_off + 24 + opt_size
        self.assertEqual(pe_buf[sec_table_off : sec_table_off + 8], b".text\x00\x00\x00")
        pe_buf[sec_table_off : sec_table_off + 8] = b".code\x00\x00\x00"
        pe_bytes = bytes(pe_buf)

        parsed = parse_pe32plus(pe_bytes)
        self.assertNotIn(".text", parsed.sections_by_name)
        self.assertIn(".code", parsed.sections_by_name)
        crate = lift_pe32plus_to_mom(pe_bytes, module_name="pe_non_text")

        with tempfile.TemporaryDirectory(prefix="pe-code-sec-") as td:
            td_path = Path(td)
            for idx, arg in enumerate([0, 23, -100]):
                expected = arg + 777
                with self.subTest(arg=arg):
                    self.assertEqual(run_lifted_pe_function(crate, "add_const", [arg]), expected)
                    elf_bytes = materialize_dropin_binary(
                        pe_bytes, "add_const", [arg], module_name="pe_non_text_nat"
                    )
                    exe_p = td_path / f"code_{idx}"
                    exe_p.write_bytes(elf_bytes)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

    def test_pe32plus_out_of_code_section_entry_export_and_pdata_fail_closed(self) -> None:
        """entry_rva, exports, and .pdata entries targeting non-executable sections,
        unmapped RVAs, or secondary executable sections must fail closed with concrete diagnostics."""
        import struct

        fn0 = bytes.fromhex("48 89 c8 c3")  # mov rax, rcx; ret
        rdata = struct.pack("<QQ", 123, 456)
        pe_base = build_minimal_pe32plus(
            fn0,
            exports={"good_fn": 0, "bad_exp": 0},
            rdata_bytes=rdata,
            pdata_entries=[(0, len(fn0))],
        )
        img = parse_pe32plus(pe_base)
        pe_off = struct.unpack_from("<I", pe_base, 0x3C)[0]
        opt_off = pe_off + 24
        opt_size = struct.unpack_from("<H", pe_base, pe_off + 20)[0]
        sec_table_off = opt_off + opt_size

        edata_sec = img.sections_by_name[".edata"]
        rdata_sec = img.sections_by_name[".rdata"]
        pdata_sec = img.sections_by_name[".pdata"]
        edata_off = edata_sec.raw_offset
        addr_funcs_rva = struct.unpack_from("<I", pe_base, edata_off + 28)[0]
        funcs_off = edata_off + (addr_funcs_rva - edata_sec.virtual_address)
        # Sorted exports: index 0 = "bad_exp", index 1 = "good_fn"
        rdata_sec_hdr_off = sec_table_off + rdata_sec.index * 40

        # 1. entry_rva targeting non-executable .rdata
        buf = bytearray(pe_base)
        struct.pack_into("<I", buf, opt_off + 16, rdata_sec.virtual_address)
        with self.assertRaisesRegex(PeLiftError, "PE32\\+ entrypoint at RVA .* targets non-executable section '\\.rdata'"):
            lift_pe32plus_to_mom(bytes(buf), module_name="bad_entry_rdata")

        # 2. entry_rva targeting unmapped RVA
        buf = bytearray(pe_base)
        struct.pack_into("<I", buf, opt_off + 16, 0x99000)
        with self.assertRaisesRegex(PeLiftError, "PE32\\+ entrypoint at RVA 0x99000 is outside mapped PE32\\+ sections"):
            lift_pe32plus_to_mom(bytes(buf), module_name="bad_entry_unmapped")

        # 3. Export targeting non-executable .rdata (data export unsupported)
        buf = bytearray(pe_base)
        struct.pack_into("<I", buf, funcs_off, rdata_sec.virtual_address)
        with self.assertRaisesRegex(PeLiftError, "PE32\\+ export 'bad_exp' at RVA .* targets non-executable section '\\.rdata'"):
            lift_pe32plus_to_mom(bytes(buf), module_name="bad_exp_rdata")

        # 4. Export targeting unmapped RVA
        buf = bytearray(pe_base)
        struct.pack_into("<I", buf, funcs_off, 0x88000)
        with self.assertRaisesRegex(PeLiftError, "PE32\\+ export 'bad_exp' at RVA 0x88000 is outside mapped PE32\\+ sections"):
            lift_pe32plus_to_mom(bytes(buf), module_name="bad_exp_unmapped")

        # 5. Secondary executable section (.rdata marked IMAGE_SCN_MEM_EXECUTE alongside .text):
        #    5a. Export targeting secondary executable section
        buf = bytearray(pe_base)
        struct.pack_into("<I", buf, rdata_sec_hdr_off + 36, rdata_sec.characteristics | 0x20000000)
        struct.pack_into("<I", buf, funcs_off, rdata_sec.virtual_address)
        with self.assertRaisesRegex(
            PeLiftError,
            "PE32\\+ export 'bad_exp' at RVA .* targets secondary executable section '\\.rdata' \\(only single code section '\\.text' is supported\\)",
        ):
            lift_pe32plus_to_mom(bytes(buf), module_name="sec_exec_exp")

        #    5b. entry_rva targeting secondary executable section
        buf = bytearray(pe_base)
        struct.pack_into("<I", buf, rdata_sec_hdr_off + 36, rdata_sec.characteristics | 0x20000000)
        struct.pack_into("<I", buf, opt_off + 16, rdata_sec.virtual_address)
        with self.assertRaisesRegex(
            PeLiftError,
            "PE32\\+ entrypoint at RVA .* targets secondary executable section '\\.rdata'",
        ):
            lift_pe32plus_to_mom(bytes(buf), module_name="sec_exec_entry")

        #    5c. .pdata RUNTIME_FUNCTION targeting secondary executable section
        buf = bytearray(pe_base)
        struct.pack_into("<I", buf, rdata_sec_hdr_off + 36, rdata_sec.characteristics | 0x20000000)
        struct.pack_into("<III", buf, pdata_sec.raw_offset, rdata_sec.virtual_address, rdata_sec.virtual_address + 4, 0)
        with self.assertRaisesRegex(
            PeLiftError,
            "PE32\\+ \\.pdata RUNTIME_FUNCTION at RVA .* targets secondary executable section '\\.rdata'",
        ):
            lift_pe32plus_to_mom(bytes(buf), module_name="sec_exec_pdata")

    def test_pe32plus_internal_leaf_callee_chain_and_pdata_tail_call_parity(self) -> None:
        """Unexported Win64 leaf helpers (no .pdata) reached via direct E8 CALL chains
        and cross-function .pdata E9 tail calls are discovered and match MOM + native parity."""
        import struct
        import subprocess
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        # Layout in .text (RVA 0x1000):
        # 0x00..0x0E (_entry, .pdata): push rdx; call +0x0A (0x10); pop rdx; add rax, rdx; ret
        #   bytes: 52 (0) | e8 0a 00 00 00 (1..5, next=6, target=0x10) | 5a (6) | 48 01 d0 (7..9) | c3 (10)
        entry_fn = bytes.fromhex("52 e8 0a 00 00 00 5a 48 01 d0 c3").ljust(16, b"\x90")
        # 0x10..0x1F (leaf sub_1010, NO .pdata): call +0x0B (0x20); add rax, 1; ret
        #   bytes: e8 0b 00 00 00 (0..4, next=5, target=0x20) | 48 83 c0 01 (5..8) | c3 (9)
        leaf_mid = bytes.fromhex("e8 0b 00 00 00 48 83 c0 01 c3").ljust(16, b"\x90")
        # 0x20..0x2F (leaf sub_1020, NO .pdata): lea rax, [rcx + rcx*2]; ret
        #   bytes: 48 8d 04 49 c3
        leaf_end = bytes.fromhex("48 8d 04 49 c3").ljust(16, b"\x90")
        # 0x30..0x35 (exported tail_caller, .pdata [0x30, 0x35)): jmp rel32 to 0x20 (-0x15 = -21)
        #   bytes: e9 eb ff ff ff (next=0x35, target=0x20)
        tail_caller = bytes.fromhex("e9 eb ff ff ff")
        text_bytes = entry_fn + leaf_mid + leaf_end + tail_caller

        pe_bytes = build_minimal_pe32plus(
            text_bytes,
            exports={"tail_caller": 0x30},
            entry_offset=0x00,
            pdata_entries=[(0x00, 0x0B), (0x30, 0x35)],
        )

        crate = lift_pe32plus_to_mom(pe_bytes, module_name="pe_leaf_chain")
        fn_names = sorted(fn.name for fn in crate.modules[0].functions)
        self.assertEqual(fn_names, ["_entry", "sub_1010", "sub_1020", "tail_caller"])

        with tempfile.TemporaryDirectory(prefix="pe-leaf-chain-") as td:
            td_path = Path(td)
            # _entry(11, 8) = (11 * 3 + 1) + 8 = 42
            self.assertEqual(run_lifted_pe_function(crate, "_entry", [11, 8]), 42)
            # tail_caller(14) = 14 * 3 = 42
            self.assertEqual(run_lifted_pe_function(crate, "tail_caller", [14]), 42)

            for label, entry, args, expected in (
                ("entry", "_entry", [11, 8], 42),
                ("tail", "tail_caller", [14], 42),
            ):
                with self.subTest(case=label):
                    elf_lin = materialize_dropin_binary(pe_bytes, entry=entry, args=args, module_name=f"nat_{label}")
                    exe_p = td_path / f"run_{label}"
                    exe_p.write_bytes(elf_lin)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

                    elf_mos = materialize_dropin_binary(
                        pe_bytes, entry=entry, args=args, module_name=f"mos_{label}", os_profile="mantleos"
                    )
                    self.assertTrue(elf_mos.startswith(b"\x7fELF"))

    def test_pe32plus_leaf_callee_discovery_fail_closed_boundaries(self) -> None:
        """Out-of-text E8 and mid-.pdata-body E8 fail closed; non-.pdata intra-function E9 does not split."""
        # 1. Out-of-text E8 target (rel32 = +0x1000 past .text) fails closed
        pe_oob = build_minimal_pe32plus(
            bytes.fromhex("e8 00 10 00 00 c3"),
            exports={"bad_oob": 0},
        )
        with self.assertRaisesRegex(PeLiftError, "unresolved direct CALL target"):
            lift_pe32plus_to_mom(pe_oob, module_name="pe_leaf_oob")

        # 2. E8 targeting mid-body of an existing .pdata RUNTIME_FUNCTION [0x10, 0x1A) must NOT split it
        # 0x00: call +0x0C (target = 0x11, inside .pdata [0x10, 0x1A)); ret
        caller = bytes.fromhex("e8 0c 00 00 00 c3").ljust(16, b"\x90")
        # 0x10: nop; mov eax, 42; ret  (len = 7 -> [0x10, 0x17))
        callee = bytes.fromhex("90 b8 2a 00 00 00 c3")
        pe_mid = build_minimal_pe32plus(
            caller + callee,
            exports={"caller": 0},
            pdata_entries=[(0x10, 0x17)],
        )
        with self.assertRaisesRegex(PeLiftError, "unresolved direct CALL target"):
            lift_pe32plus_to_mom(pe_mid, module_name="pe_leaf_mid_pdata")

        # 3. Non-.pdata function with intra-function E9 forward jump does NOT falsely split
        # 0x00: mov eax, 42 (5B) | jmp +5 (e9 05 00 00 00, next=10, target=15) | mov eax, 99 (5B, dead) | ret (15)
        intra_e9 = bytes.fromhex("b8 2a 00 00 00 e9 05 00 00 00 b8 63 00 00 00 c3")
        pe_intra = build_minimal_pe32plus(intra_e9, exports={"intra": 0})
        crate = lift_pe32plus_to_mom(pe_intra, module_name="pe_intra_e9")
        self.assertEqual([fn.name for fn in crate.modules[0].functions], ["intra"])
        self.assertEqual(run_lifted_pe_function(crate, "intra", []), 42)

        # 4. E8 targeting mid-body of a pre-existing non-.pdata exported function MUST NOT split it
        #    (OpenCode review repro: caller@0x00 calls 0x15 inside victim@0x10 = mov eax,7; add eax,1; ret)
        caller_mid = bytes.fromhex("e8 10 00 00 00 c3").ljust(16, b"\x90")
        victim = bytes.fromhex("b8 07 00 00 00 83 c0 01 c3")
        pe_non_pdata_mid = build_minimal_pe32plus(
            caller_mid + victim,
            exports={"caller": 0x00, "victim": 0x10},
        )
        with self.assertRaisesRegex(PeLiftError, "unresolved direct CALL target sec\\+0x15"):
            lift_pe32plus_to_mom(pe_non_pdata_mid, module_name="pe_non_pdata_mid")

        # 5. E8 targeting right after an early RET inside a non-.pdata function when an earlier Jcc
        #    branches across the split point MUST NOT split it
        #    victim@0x10: test ecx,ecx (2B); jz +6 (2B -> 0x1A); mov eax,1 (5B); ret (1B @ 0x19); mov eax,2 (5B @ 0x1A); ret
        caller_br = bytes.fromhex("e8 15 00 00 00 c3").ljust(16, b"\x90")  # next=5, +0x15 = 0x1A
        victim_br = bytes.fromhex("85 c9 74 06 b8 01 00 00 00 c3 b8 02 00 00 00 c3")
        pe_br_split = build_minimal_pe32plus(
            caller_br + victim_br,
            exports={"caller": 0x00, "victim": 0x10},
        )
        with self.assertRaisesRegex(PeLiftError, "unresolved direct CALL target sec\\+0x1a"):
            lift_pe32plus_to_mom(pe_br_split, module_name="pe_br_split")

        # 6. .pdata-bounded E9 tail call targeting mid-body of a non-.pdata export MUST NOT split it
        tail_mid = bytes.fromhex("e9 10 00 00 00").ljust(16, b"\x90")  # next=5, +0x10 = 0x15
        pe_e9_mid = build_minimal_pe32plus(
            tail_mid + victim,
            exports={"caller": 0x00, "victim": 0x10},
            pdata_entries=[(0x00, 0x05)],
        )
        with self.assertRaisesRegex(PeLiftError, "branch target 0x15"):
            lift_pe32plus_to_mom(pe_e9_mid, module_name="pe_e9_non_pdata_mid")

        # 7. Positive dual: legitimate unexported leaf physically between two non-.pdata exports
        #    exp_a@0x00 (call 0x10; ret; pad) -> leaf@0x10 (mov eax, 42; ret; pad) -> exp_b@0x20 (mov eax, 99; ret)
        exp_a = bytes.fromhex("e8 0b 00 00 00 c3").ljust(16, b"\x90")
        leaf_between = bytes.fromhex("b8 2a 00 00 00 c3").ljust(16, b"\x90")
        exp_b = bytes.fromhex("b8 63 00 00 00 c3")
        pe_between = build_minimal_pe32plus(
            exp_a + leaf_between + exp_b,
            exports={"exp_a": 0x00, "exp_b": 0x20},
        )
        crate_between = lift_pe32plus_to_mom(pe_between, module_name="pe_leaf_between_exports")
        self.assertEqual(sorted(fn.name for fn in crate_between.modules[0].functions), ["exp_a", "exp_b", "sub_1010"])
        self.assertEqual(run_lifted_pe_function(crate_between, "exp_a", []), 42)
        self.assertEqual(run_lifted_pe_function(crate_between, "exp_b", []), 99)

        # 8. Positive dual: non-.pdata function with early RET whose end_pos == forward branch target,
        #    followed immediately by an else block containing a direct E8 call to an unexported leaf
        #    (OpenCode review d8a8 repro)
        #    0x00: test ecx,ecx (2B); jz +3 (2B -> 0x07); xor eax,eax (2B); ret (1B, end_pos=0x07);
        #    0x07: call +4 (5B -> 0x10); ret (1B); pad to 0x10
        #    0x10: mov eax, 42 (5B); ret (1B)
        foo_early_ret = bytes.fromhex("85 c9 74 03 31 c0 c3 e8 04 00 00 00 c3").ljust(16, b"\x90")
        helper_42 = bytes.fromhex("b8 2a 00 00 00 c3")
        pe_early_ret = build_minimal_pe32plus(
            foo_early_ret + helper_42,
            exports={"foo": 0x00},
        )
        crate_early = lift_pe32plus_to_mom(pe_early_ret, module_name="pe_early_ret_else_call")
        self.assertEqual(sorted(fn.name for fn in crate_early.modules[0].functions), ["foo", "sub_1010"])
        self.assertEqual(run_lifted_pe_function(crate_early, "foo", [0]), 42)
        self.assertEqual(run_lifted_pe_function(crate_early, "foo", [1]), 0)

    def test_pe32plus_leaf_discovery_work_budgets_fail_closed(self) -> None:
        """Discovery must bound scan starts, scanned bytes (including overlaps), and split validation."""
        from unittest import mock
        from ubeloer_primitives.self_compiler.mom import pe_lifter

        # 1. High-count initial exports exceed the scanned-start budget before scanning.
        n_exports = pe_lifter._MAX_DISCOVERY_SCANNED_STARTS + 1
        high_count_pe = build_minimal_pe32plus(
            b"\xc3" * n_exports,
            exports={f"f{i}": i for i in range(n_exports)},
            entry_offset=0,
        )
        with self.assertRaisesRegex(
            PeLiftError, r"Excessive PE32\+ internal callee discovery scan starts budget"
        ):
            lift_pe32plus_to_mom(high_count_pe, module_name="pe_high_export_count")

        # 2. Overlapping non-.pdata scans count toward the scanned-byte budget.
        #    caller@0x00 scans [0,0x20) (32B) and discovers leaf@0x10, whose scan
        #    [0x10,0x20) (16B) overlaps caller's scan: 48 function-scan bytes,
    #    plus 2 suffix-trim inspections = 50 total charged bytes.
        caller = bytes.fromhex("e8 0b 00 00 00 c3").ljust(16, b"\x90")
        leaf = bytes.fromhex("b8 2a 00 00 00 c3").ljust(16, b"\x90")
        tail = bytes.fromhex("c3")
        overlap_pe = build_minimal_pe32plus(
            caller + leaf + tail,
            exports={"caller": 0x00, "tail": 0x20},
            entry_offset=0,
        )
        crate_ok = lift_pe32plus_to_mom(overlap_pe, module_name="pe_overlap_ok")
        self.assertEqual(
            sorted(fn.name for fn in crate_ok.modules[0].functions),
            ["caller", "sub_1010", "tail"],
        )
        with mock.patch.object(pe_lifter, "_MAX_DISCOVERY_SCANNED_BYTES", 40):
            with self.assertRaisesRegex(
                PeLiftError,
                r"scanned bytes budget \(50 > 40; overlapping scans and INT3 trim inspections charged when applicable\)",
            ):
                lift_pe32plus_to_mom(overlap_pe, module_name="pe_overlap_budget")

        # 3. Repeated forward-call chain + large INT3 tail: every suffix trim
        #    pass is charged, so the second trim scan trips the bounded budget
        #    instead of repeatedly copying/scanning the 0xCC tail outside it.
        chain_fn = bytes.fromhex("e8 0b 00 00 00 c3").ljust(16, b"\x90")
        chain_text = chain_fn * 8 + bytes.fromhex("b8 2a 00 00 00 c3") + (b"\xcc" * 4096)
        chain_pe = build_minimal_pe32plus(
            chain_text, exports={"f0": 0x00}, entry_offset=0,
        )
        crate_chain = lift_pe32plus_to_mom(chain_pe, module_name="pe_int3_chain_ok")
        self.assertGreaterEqual(len(crate_chain.modules[0].functions), 2)
        with mock.patch.object(pe_lifter, "_MAX_DISCOVERY_SCANNED_BYTES", 8192):
            with self.assertRaisesRegex(
                PeLiftError, r"scanned bytes budget.*INT3 trim inspections charged when applicable"
            ):
                lift_pe32plus_to_mom(chain_pe, module_name="pe_int3_trim_budget")

        # 4. Split-validation work is also bounded fail-closed.
        with mock.patch.object(pe_lifter, "_MAX_DISCOVERY_SPLIT_CHECK_BYTES", 8):
            with self.assertRaisesRegex(
                PeLiftError, r"split-validation bytes budget"
            ):
                lift_pe32plus_to_mom(overlap_pe, module_name="pe_split_budget")

    @unittest.skipUnless(
        shutil.which("clang") and shutil.which("lld-link"),
        "clang and lld-link required for real stripped PE32+ EXE test",
    )
    def test_pe32plus_real_clang_lld_stripped_exe_leaf_helper_parity(self) -> None:
        """Real clang + lld-link stripped Win64 PE32+ .exe calling an unexported static leaf helper."""
        import struct
        import subprocess
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        src = r"""
#include <stdint.h>
__attribute__((noinline))
static int64_t helper(int64_t x) {
    return x * 3 + 1;
}
static const int64_t seeds[4] = {2, 5, 11, 13};
int64_t app_entry(int64_t a, int64_t b) {
    return helper(seeds[a & 3]) + b;
}
"""
        with tempfile.TemporaryDirectory(prefix="pe-clang-exe-") as td:
            td_path = Path(td)
            c_path = td_path / "win_app.c"
            obj_path = td_path / "win_app.obj"
            exe_path = td_path / "win_app.exe"
            c_path.write_text(src, encoding="utf-8")
            r1 = subprocess.run(
                [
                    "clang", "--target=x86_64-pc-windows-msvc", "-O2",
                    "-fno-stack-protector", "-mno-stack-arg-probe",
                    "-c", str(c_path), "-o", str(obj_path),
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            r2 = subprocess.run(
                ["lld-link", "/SUBSYSTEM:CONSOLE", "/ENTRY:app_entry", "/OPT:REF", f"/OUT:{exe_path}", str(obj_path)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)

            pe_bytes = exe_path.read_bytes()
            crate = lift_pe32plus_to_mom(pe_bytes, module_name="win_app_exe")
            self.assertEqual(run_lifted_pe_function(crate, "_entry", [2, 8]), 42)

            elf_lin = materialize_dropin_binary(pe_bytes, entry="_entry", args=[2, 8], module_name="win_app_nat")
            out_lin = td_path / "win_app_nat"
            out_lin.write_bytes(elf_lin)
            out_lin.chmod(0o755)
            proc = subprocess.run([str(out_lin)], capture_output=True, timeout=10)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(struct.unpack("<q", proc.stdout)[0], 42)

            elf_mos = materialize_dropin_binary(
                pe_bytes, entry="_entry", args=[2, 8], module_name="win_app_mos", os_profile="mantleos"
            )
            self.assertTrue(elf_mos.startswith(b"\x7fELF"))

    def test_pe32plus_switch_jump_table_rdata_parity_and_writable_data_fail_closed(self) -> None:
        """PE32+ switch jump table in read-only .rdata lifts and matches MOM/native/MantleOS parity;
        writable .data table, out-of-function target, and unguarded indirect jmp fail closed."""
        import struct
        import subprocess
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        # Layout in .text (RVA 0x1000), table at .rdata (RVA 0x3000) or .data (RVA 0x3000):
        # 0x00: cmp rcx, 3               (48 83 f9 03)      -> 4B
        # 0x04: ja +0x2d (0x33 default)  (77 2d)            -> 2B (next=0x06, target=0x33)
        # 0x06: mov rax, rdx             (48 89 d0)         -> 3B
        # 0x09: lea rdx, [rip+disp32]    (48 8d 15 disp32)  -> 7B (lea_end=0x10)
        # 0x10: movsxd rcx, [rdx+rcx*4]  (48 63 0c 8a)      -> 4B
        # 0x14: add rcx, rdx             (48 01 d1)         -> 3B
        # 0x17: jmp rcx                  (ff e1)            -> 2B
        # 0x19: case 0: add rax, 1; ret  (48 83 c0 01 c3)   -> 5B
        # 0x1e: case 1: add rax, 10; ret (48 83 c0 0a c3)   -> 5B
        # 0x23: case 2: xor rax, 0x55; ret (48 83 f0 55 c3) -> 5B
        # 0x28: case 3: sub rax, 7; ret  (48 83 e8 07 c3)   -> 5B
        # 0x2d: nop*6                    (90 * 6)           -> 6B
        # 0x33: default: mov rax,-1; ret (48 c7 c0 ff ff ff ff c3) -> 8B
        text_rva = 0x1000
        table_rva = 0x3000
        disp_to_table = table_rva - (text_rva + 0x10)
        code = (
            bytes.fromhex("48 83 f9 03 77 2d 48 89 d0 48 8d 15")
            + struct.pack("<i", disp_to_table)
            + bytes.fromhex("48 63 0c 8a 48 01 d1 ff e1")
            + bytes.fromhex("48 83 c0 01 c3")
            + bytes.fromhex("48 83 c0 0a c3")
            + bytes.fromhex("48 83 f0 55 c3")
            + bytes.fromhex("48 83 e8 07 c3")
            + b"\x90" * 6
            + bytes.fromhex("48 c7 c0 ff ff ff ff c3")
        )
        case_offs = (0x19, 0x1E, 0x23, 0x28)
        table_bytes = b"".join(struct.pack("<i", (text_rva + o) - table_rva) for o in case_offs)

        # 1. Positive: read-only .rdata table -> MOM + native Linux + MantleOS parity
        pe_ro = build_minimal_pe32plus(code, exports={"sw4": 0}, rdata_bytes=table_bytes)
        crate = lift_pe32plus_to_mom(pe_ro, module_name="pe_sw4_ro")
        cases = [(0, 41, 42), (1, 32, 42), (2, 0x7F, 0x2A), (3, 49, 42), (4, 10, -1), (-1, 10, -1)]
        with tempfile.TemporaryDirectory(prefix="pe-sw4-") as td:
            td_path = Path(td)
            for idx, (op, x, expected) in enumerate(cases):
                with self.subTest(op=op, x=x):
                    self.assertEqual(run_lifted_pe_function(crate, "sw4", [op, x]), expected)
                    elf_lin = materialize_dropin_binary(pe_ro, entry="sw4", args=[op, x], module_name=f"sw4_{idx}")
                    exe_p = td_path / f"sw4_{idx}"
                    exe_p.write_bytes(elf_lin)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)
            elf_mos = materialize_dropin_binary(
                pe_ro, entry="sw4", args=[0, 41], module_name="sw4_mos", os_profile="mantleos"
            )
            self.assertTrue(elf_mos.startswith(b"\x7fELF"))

        # 2. Negative: same switch table placed in writable .data must fail closed
        pe_rw = build_minimal_pe32plus(code, exports={"sw4": 0}, data_bytes=table_bytes)
        with self.assertRaisesRegex(PeLiftError, "outside supplied read-only data ranges"):
            lift_pe32plus_to_mom(pe_rw, module_name="pe_sw4_rw")

        # 3. Negative: switch table in .rdata with out-of-function target fails closed
        bad_table = struct.pack("<iiii", (text_rva + 0x19) - table_rva, 0x5000, (text_rva + 0x23) - table_rva, (text_rva + 0x28) - table_rva)
        pe_oob = build_minimal_pe32plus(code, exports={"sw4": 0}, rdata_bytes=bad_table)
        with self.assertRaisesRegex(PeLiftError, "outside the function"):
            lift_pe32plus_to_mom(pe_oob, module_name="pe_sw4_oob")

        # 4. Negative: unguarded indirect jmp rcx still fails closed
        pe_raw_jmp = build_minimal_pe32plus(bytes.fromhex("ff e1"), exports={"raw_jmp": 0}, rdata_bytes=table_bytes)
        with self.assertRaisesRegex(PeLiftError, "unsupported indirect register jmp"):
            lift_pe32plus_to_mom(pe_raw_jmp, module_name="pe_raw_jmp")

    def test_pe32plus_switch_live_register_flag_preservation_and_crate_budget(self) -> None:
        """Verify live LEA base, target dst, and ADD carry flag survive PE switch dispatch
        (MOM + native parity), and crate-wide 8192 switch-entry budget fails closed across PE functions."""
        import struct
        import subprocess
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        # 1. Live register + negative-rel32 ADD CF=1 preservation on PE32+
        text_rva = 0x1000
        table_rva = 0x3000
        disp_to_table = table_rva - (text_rva + 0x0D)
        code = (
            bytes.fromhex("48 83 f9 01")            # 0x00: cmp rcx, 1
            + bytes.fromhex("77 25")                # 0x04: ja +0x25 -> 0x2b (default)
            + bytes.fromhex("48 8d 15") + struct.pack("<i", disp_to_table)  # 0x06: lea rdx, [rip+disp32]
            + bytes.fromhex("48 63 0c 8a")          # 0x0d: movsxd rcx, [rdx+rcx*4]
            + bytes.fromhex("48 01 d1")             # 0x11: add rcx, rdx (negative rel32 -> CF=1)
            + bytes.fromhex("ff e1")                # 0x14: jmp rcx
            + bytes.fromhex("72 06")                # 0x16 (case 0): jc +6 -> 0x1e
            + bytes.fromhex("b8 64 00 00 00 c3")    # 0x18: mov eax, 100; ret
            + bytes.fromhex("48 89 c8 48 29 d0 c3") # 0x1e: mov rax, rcx; sub rax, rdx; ret
            + bytes.fromhex("b8 4d 00 00 00 c3")    # 0x25 (case 1): mov eax, 77; ret
            + bytes.fromhex("b8 07 00 00 00 c3")    # 0x2b (default): mov eax, 7; ret
        )
        rel_case0 = (text_rva + 0x16) - table_rva   # negative (-0x1fea)
        rel_case1 = (text_rva + 0x25) - table_rva
        table_bytes = struct.pack("<ii", rel_case0, rel_case1)
        pe_live = build_minimal_pe32plus(code, exports={"sw_live": 0}, rdata_bytes=table_bytes)
        crate_live = lift_pe32plus_to_mom(pe_live, module_name="pe_sw_live")
        with tempfile.TemporaryDirectory(prefix="pe-sw-live-") as td:
            td_path = Path(td)
            for op, expected in ((0, rel_case0), (1, 77), (2, 7)):
                with self.subTest(op=op):
                    self.assertEqual(run_lifted_pe_function(crate_live, "sw_live", [op]), expected)
                    elf_lin = materialize_dropin_binary(pe_live, entry="sw_live", args=[op], module_name=f"live_{op}")
                    exe_p = td_path / f"live_{op}"
                    exe_p.write_bytes(elf_lin)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

        # 2. Crate-wide 8192 switch expansion budget across multiple PE functions (256 entries/table)
        def _build_multi_switch_pe(n_funcs: int) -> bytes:
            fn_stride = 0x28
            text_buf = bytearray()
            rdata_buf = bytearray()
            exports: Dict[str, int] = {}
            pdata_entries: List[Tuple[int, int]] = []
            for i in range(n_funcs):
                fn_off = i * fn_stride
                tbl_rva = table_rva + i * 256 * 4
                disp = tbl_rva - (text_rva + fn_off + 0x10)
                fn_code = (
                    bytes.fromhex("48 81 f9 ff 00 00 00")  # 0x00: cmp rcx, 255
                    + bytes.fromhex("77 17")               # 0x07: ja +0x17 -> 0x20 (default)
                    + bytes.fromhex("48 8d 15") + struct.pack("<i", disp)  # 0x09: lea rdx, [rip+disp32]
                    + bytes.fromhex("48 63 0c 8a")         # 0x10: movsxd rcx, [rdx+rcx*4]
                    + bytes.fromhex("48 01 d1")            # 0x14: add rcx, rdx
                    + bytes.fromhex("ff e1")               # 0x17: jmp rcx
                    + bytes.fromhex("b8 01 00 00 00 c3")   # 0x19: mov eax, 1; ret
                    + b"\x90"                              # 0x1f: nop
                    + bytes.fromhex("b8 00 00 00 00 c3")   # 0x20: mov eax, 0; ret
                    + b"\x90\x90"                          # 0x26: pad to 0x28
                )
                assert len(fn_code) == fn_stride
                text_buf.extend(fn_code)
                exports[f"sw_{i}"] = fn_off
                pdata_entries.append((fn_off, fn_off + fn_stride))
                rel_target = (text_rva + fn_off + 0x19) - tbl_rva
                rdata_buf.extend(struct.pack("<i", rel_target) * 256)
            return build_minimal_pe32plus(
                bytes(text_buf), exports=exports, rdata_bytes=bytes(rdata_buf), pdata_entries=pdata_entries
            )

        # 32 * 256 = 8192 fits crate budget; 33 * 256 = 8448 must fail closed
        pe_ok = _build_multi_switch_pe(32)
        crate_ok = lift_pe32plus_to_mom(pe_ok, module_name="pe_sw_budget_ok")
        self.assertEqual(run_lifted_pe_function(crate_ok, "sw_31", [255]), 1)
        self.assertEqual(run_lifted_pe_function(crate_ok, "sw_31", [256]), 0)

        pe_over = _build_multi_switch_pe(33)
        with self.assertRaisesRegex(PeLiftError, "budget"):
            lift_pe32plus_to_mom(pe_over, module_name="pe_sw_budget_over")

    @unittest.skipUnless(
        shutil.which("clang") and shutil.which("lld-link"),
        "clang and lld-link required for real Win64 switch jump-table DLL test",
    )
    def test_pe32plus_real_clang_lld_win64_os_dispatch_switch_table_parity(self) -> None:
        """Real clang + lld-link Win64 PE32+ DLL with 8-case switch jump table matches MOM/native/MantleOS."""
        import struct
        import subprocess
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        src = r"""
#include <stdint.h>
__declspec(dllexport) int64_t __cdecl os_dispatch(int64_t op, int64_t x) {
    switch (op) {
        case 0: return x + 1;
        case 1: return x * 3;
        case 2: return x ^ 0x55;
        case 3: return (x >> 2) + 7;
        case 4: return x - 11;
        case 5: return (x << 1) | 1;
        case 6: return ~x;
        case 7: return x + 42;
        default: return -1;
    }
}
"""
        def _oracle(op: int, x: int) -> int:
            if op == 0: return x + 1
            if op == 1: return x * 3
            if op == 2: return x ^ 0x55
            if op == 3: return (x >> 2) + 7
            if op == 4: return x - 11
            if op == 5: return (x << 1) | 1
            if op == 6: return ~x
            if op == 7: return x + 42
            return -1

        with tempfile.TemporaryDirectory(prefix="pe-clang-switch-") as td:
            td_path = Path(td)
            c_path = td_path / "os_dispatch.c"
            obj_path = td_path / "os_dispatch.obj"
            dll_path = td_path / "os_dispatch.dll"
            c_path.write_text(src, encoding="utf-8")
            r1 = subprocess.run(
                [
                    "clang", "--target=x86_64-pc-windows-msvc", "-O2",
                    "-fno-stack-protector", "-mno-stack-arg-probe",
                    "-c", str(c_path), "-o", str(obj_path),
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r1.returncode, 0, r1.stderr)
            r2 = subprocess.run(
                ["lld-link", "/DLL", "/NOENTRY", "/OPT:REF", f"/OUT:{dll_path}", str(obj_path)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r2.returncode, 0, r2.stderr)

            pe_bytes = dll_path.read_bytes()
            # Confirm the compiled DLL actually contains a register indirect jmp (0xFF 0xE0..0xE7)
            img = parse_pe32plus(pe_bytes)
            text_sec = next(s for s in img.sections if s.is_executable)
            self.assertTrue(
                any(bytes([0xFF, 0xE0 + r]) in text_sec.data for r in range(8)),
                "Expected clang -O2 to emit a jump-table indirect register jmp",
            )

            crate = lift_pe32plus_to_mom(pe_bytes, module_name="win64_os_dispatch")
            for op in (-1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 999):
                x = 140
                expected = _oracle(op, x)
                with self.subTest(op=op):
                    self.assertEqual(run_lifted_pe_function(crate, "os_dispatch", [op, x]), expected)

            # Native Linux execution parity on representative cases (case 3 -> 42, default -> -1)
            for label, op, x, expected in (("case3", 3, 140, 42), ("default", 99, 140, -1)):
                elf_lin = materialize_dropin_binary(
                    pe_bytes, entry="os_dispatch", args=[op, x], module_name=f"nat_{label}"
                )
                out_lin = td_path / f"nat_{label}"
                out_lin.write_bytes(elf_lin)
                out_lin.chmod(0o755)
                proc = subprocess.run([str(out_lin)], capture_output=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

            # MantleOS profile materialization succeeds cleanly
            elf_mos = materialize_dropin_binary(
                pe_bytes, entry="os_dispatch", args=[3, 140], module_name="mos_os_dispatch", os_profile="mantleos"
            )
            self.assertTrue(elf_mos.startswith(b"\x7fELF"))

    def test_pe32plus_walker_scalar_f64_reg_direct_and_fail_closed_forms(self) -> None:
        """PE32+ x86-64 walker decodes all 8 bounded register-direct scalar f64 opcodes
        (preserving trailing CALL/RIP-reloc discovery) and stops fail-closed on memory forms,
        32-bit conversions (missing REX.W), unsupported/extra prefixes, and truncation."""
        from ubeloer_primitives.self_compiler.mom.pe_lifter import (
            _synthesize_pe_rip_relocs,
            _walk_pe_x86_64,
        )

        # 1. Positive: all 8 reg-direct scalar f64 opcodes (both low and REX-extended regs),
        #    followed by a RIP-relative load and a direct rel32 CALL + RET.
        #    F2 48 0F 2A C1       cvtsi2sd xmm0, rcx       (5B)
        #    F2 4D 0F 2A C0       cvtsi2sd xmm8, r8        (5B)
        #    F2 0F 10 C8          movsd    xmm1, xmm0      (4B)
        #    F2 41 0F 58 C8       addsd    xmm1, xmm8      (5B)
        #    F2 45 0F 5C F8       subsd    xmm15, xmm8     (5B)
        #    F2 41 0F 59 CF       mulsd    xmm1, xmm15     (5B)
        #    F2 0F 5E C8          divsd    xmm1, xmm0      (4B)
        #    66 41 0F 2E C8       ucomisd  xmm1, xmm8      (5B)
        #    F2 4C 0F 2C C1       cvttsd2si r8, xmm1       (5B)
        #    48 8B 05 00 20 00 00 mov      rax, [rip+0x2000] (7B)
        #    E8 10 00 00 00       call     +0x10           (5B)
        #    C3                   ret                      (1B)
        seq = bytes.fromhex(
            "f2 48 0f 2a c1"
            "f2 4d 0f 2a c0"
            "f2 0f 10 c8"
            "f2 41 0f 58 c8"
            "f2 45 0f 5c f8"
            "f2 41 0f 59 cf"
            "f2 0f 5e c8"
            "66 41 0f 2e c8"
            "f2 4c 0f 2c c1"
            "48 8b 05 00 20 00 00"
            "e8 10 00 00 00"
            "c3"
        )
        events = list(_walk_pe_x86_64(seq))
        stops = [e for e in events if e[0] == "decode_stop"]
        self.assertEqual(stops, [], f"unexpected decode_stop in valid scalar f64 sequence: {events}")
        insns = [e for e in events if e[0] == "insn"]
        self.assertEqual(len(insns), 12)
        self.assertEqual(insns[-1], ("insn", len(seq) - 1, len(seq), "term", None))
        rip_events = [e for e in events if e[0] == "rip_disp"]
        self.assertEqual(len(rip_events), 1)
        rel32_events = [e for e in events if e[0] == "rel32_branch"]
        self.assertEqual(len(rel32_events), 1)
        self.assertEqual(rel32_events[0][1], 0xE8)
        self.assertEqual(rel32_events[0][4], 0x10)

        # 2. RIP-relative relocation synthesis succeeds for trailing data load after scalar f64 ops
        relocs: Dict[int, object] = {}
        data_syms: Dict[int, int] = {}
        next_id = _synthesize_pe_rip_relocs(
            code=seq,
            text_rva=0x1000,
            fn_off=0,
            map_rva_to_data_addr=lambda rva: 0x04100000 if rva == 0x3032 else None,
            relocs_by_sec_off=relocs,
            data_sym_addrs=data_syms,
            next_sym_id=1,
        )
        self.assertEqual(next_id, 2)
        self.assertEqual(len(relocs), 1)
        self.assertEqual(data_syms, {1: 0x04100000})

        # 3. Negative fail-closed cases: 32-bit 2A/2C, extra/wrong prefixes, 0x11 reg-reg, truncation
        bad_insns = [
            ("cvtsi2sd_32bit_no_rexw", "f2 0f 2a c0"),
            ("cvtsi2sd_32bit_rex_b", "f2 41 0f 2a c0"),
            ("cvttsd2si_32bit_no_rexw", "f2 0f 2c c0"),
            ("cvttsd2si_32bit_rex_r", "f2 44 0f 2c c0"),
            ("addsd_extra_66_f2", "66 f2 0f 58 c1"),
            ("addsd_extra_f2_66", "f2 66 0f 58 c1"),
            ("addsd_dup_f2", "f2 f2 0f 58 c1"),
            ("addsd_lock_f0", "f0 f2 0f 58 c1"),
            ("addsd_addr_67", "67 f2 0f 58 c1"),
            ("addsd_seg_fs", "64 f2 0f 58 c1"),
            ("addss_f3_unsupported", "f3 0f 58 c1"),
            ("addpd_66_unsupported", "66 0f 58 c1"),
            ("ucomiss_no_prefix", "0f 2e c1"),
            ("ucomisd_wrong_f2", "f2 0f 2e c1"),
            ("ucomisd_dup_66", "66 66 0f 2e c1"),
            ("ucomisd_extra_f3", "f3 66 0f 2e c1"),
            ("movsd_store_0x11", "f2 0f 11 c1"),
            ("trunc_addsd", "f2 0f 58"),
            ("trunc_ucomisd", "66 0f 2e"),
            ("trunc_cvtsi2sd", "f2 48 0f 2a"),
        ]
        for label, hex_bytes in bad_insns:
            with self.subTest(bad=label):
                evs = list(_walk_pe_x86_64(bytes.fromhex(hex_bytes)))
                self.assertEqual(evs, [("decode_stop", 0)], f"{label} must stop fail-closed at 0")

        # 4. Positive end-to-end PE32+ scalar f64 lifting + interpreter + native differential parity
        #    (a) All 8 reg-direct scalar f64 opcodes including extended xmm8/r8 + UCOMISD branch + NaN/Inf
        import struct
        import subprocess
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        f64_all8_code = bytes.fromhex(
            "f2 48 0f 2a c1"  # cvtsi2sd xmm0, rcx
            "f2 4d 0f 2a c0"  # cvtsi2sd xmm8, r8
            "f2 48 0f 2a ca"  # cvtsi2sd xmm1, rdx
            "f2 0f 10 d0"     # movsd    xmm2, xmm0
            "f2 0f 58 d1"     # addsd    xmm2, xmm1
            "f2 41 0f 5c d0"  # subsd    xmm2, xmm8
            "f2 0f 59 d0"     # mulsd    xmm2, xmm0
            "f2 0f 5e d1"     # divsd    xmm2, xmm1
            "66 41 0f 2e d0"  # ucomisd  xmm2, xmm8
            "77 06"           # ja       +6 (over cvttsd2si+ret)
            "f2 48 0f 2c c2"  # cvttsd2si rax, xmm2
            "c3"              # ret
            "f2 41 0f 58 d0"  # addsd    xmm2, xmm8
            "f2 48 0f 2c c2"  # cvttsd2si rax, xmm2
            "c3"              # ret
        )
        pe_all8 = build_minimal_pe32plus(f64_all8_code, exports={"f64_all8": 0})
        crate_all8 = lift_pe32plus_to_mom(pe_all8, module_name="pe_f64_all8")
        int64_min = -(1 << 63)
        all8_cases = [
            ((10, 2, 3), 48),            # (10+2-3)*10/2 = 45.0 > 3 -> 48
            ((-6, 3, 2), 12),            # (-6+3-2)*(-6)/3 = 10.0 > 2 -> 12
            ((4, 8, 5), 3),              # (4+8-5)*4/8 = 3.5 <= 5 -> 3
            ((3, 2, 10), -7),            # (3+2-10)*3/2 = -7.5 <= 10 -> -7
            ((0, 0, 0), int64_min),      # 0/0 = NaN -> ja not taken -> indefinite
            ((10, 0, 1), int64_min),     # +inf > 1 -> ja taken -> +inf -> indefinite
        ]
        with tempfile.TemporaryDirectory(prefix="pe-f64-all8-") as td:
            td_path = Path(td)
            for idx, (args, expected) in enumerate(all8_cases):
                with self.subTest(f64_all8=args):
                    interp_val = run_lifted_pe_function(crate_all8, "f64_all8", list(args))
                    self.assertEqual(interp_val, expected)
                    elf_lin = materialize_dropin_binary(
                        pe_all8, entry="f64_all8", args=list(args), module_name=f"pe_f64_all8_{idx}"
                    )
                    exe_p = td_path / f"pe_f64_all8_{idx}"
                    exe_p.write_bytes(elf_lin)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

            # MantleOS profile materialization succeeds cleanly for PE scalar f64
            elf_mos = materialize_dropin_binary(
                pe_all8, entry="f64_all8", args=[10, 2, 3], module_name="mos_pe_f64", os_profile="mantleos"
            )
            self.assertTrue(elf_mos.startswith(b"\x7fELF"))

        #    (b) Scalar f64 ops followed by internal leaf CALL discovery + RIP-relative .data load
        #        .text at RVA 0x1000, .edata at 0x2000, .data at 0x3000 -> disp32 at 0x1013..0x101a is 0x3000 - 0x101a = 0x1fe6
        text_rva = 0x1000
        data_rva = 0x3000
        disp_data = data_rva - (text_rva + 0x1A)
        f64_call_rip_code = (
            bytes.fromhex("f2 48 0f 2a c1")                # 0x00: cvtsi2sd xmm0, rcx
            + bytes.fromhex("f2 0f 58 c0")                 # 0x05: addsd xmm0, xmm0 (2*a)
            + bytes.fromhex("f2 48 0f 2c c8")              # 0x09: cvttsd2si rcx, xmm0
            + bytes.fromhex("e8 0c 00 00 00")              # 0x0e: call +0x0c -> 0x1f (unexported leaf)
            + bytes.fromhex("48 03 05") + struct.pack("<i", disp_data)  # 0x13: add rax, [rip+disp32]
            + bytes.fromhex("c3")                          # 0x1a: ret
            + bytes.fromhex("90 90 90 90")                 # 0x1b..0x1e: pad
            + bytes.fromhex("f2 48 0f 2a c1")              # 0x1f (leaf): cvtsi2sd xmm0, rcx
            + bytes.fromhex("f2 0f 59 c0")                 # 0x24: mulsd xmm0, xmm0 ((2*a)^2)
            + bytes.fromhex("f2 48 0f 2c c0")              # 0x28: cvttsd2si rax, xmm0
            + bytes.fromhex("c3")                          # 0x2d: ret
        )
        pe_call_rip = build_minimal_pe32plus(
            f64_call_rip_code,
            exports={"f64_call_rip": 0},
            data_bytes=struct.pack("<q", 6),
        )
        crate_call_rip = lift_pe32plus_to_mom(pe_call_rip, module_name="pe_f64_call_rip")
        with tempfile.TemporaryDirectory(prefix="pe-f64-call-rip-") as td:
            td_path = Path(td)
            for a, expected in ((3, 42), (-4, 70), (0, 6)):  # (2*a)^2 + 6
                with self.subTest(f64_call_rip=a):
                    self.assertEqual(run_lifted_pe_function(crate_call_rip, "f64_call_rip", [a]), expected)
                    elf_lin = materialize_dropin_binary(
                        pe_call_rip, entry="f64_call_rip", args=[a], module_name=f"pe_f64_cr_{a}"
                    )
                    exe_p = td_path / f"pe_f64_cr_{a}"
                    exe_p.write_bytes(elf_lin)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

        # 5. High-level lift_pe32plus_to_mom remains fail-closed on unsupported 32-bit widths,
        #    duplicate/conflicting prefixes, unsupported single-precision/0x11-reg/MOVQ-mem/non-self-XOR forms
        high_level_bad = [
            ("lift_cvtsi2sd_32bit", "f2 0f 2a c0 c3"),
            ("lift_cvttsd2si_32bit", "f2 0f 2c c0 c3"),
            ("lift_dup_f2", "f2 f2 0f 58 c1 c3"),
            ("lift_dup_66", "66 66 0f 2e c1 c3"),
            ("lift_conflict_66_f2", "66 f2 0f 58 c1 c3"),
            ("lift_addss_f3", "f3 0f 58 c1 c3"),
            ("lift_movsd_store_reg_0x11", "f2 0f 11 c1 c3"),
            ("lift_movq_mem_6e", "66 48 0f 6e 00 c3"),
            ("lift_movd_32bit_6e", "66 0f 6e c0 c3"),
            ("lift_xorps_rex_w", "48 0f 57 c0 c3"),
            ("lift_xorpd_rex_x", "66 42 0f 57 c0 c3"),
        ]
        for label, hex_bytes in high_level_bad:
            with self.subTest(lift_bad=label):
                pe_bad = build_minimal_pe32plus(bytes.fromhex(hex_bytes), exports={"bad_fn": 0})
                with self.assertRaises(PeLiftError, msg=f"{label} must fail closed in lift_pe32plus_to_mom"):
                    lift_pe32plus_to_mom(pe_bad, module_name=label)

    def test_pe32plus_walker_a3b_scalar_f64_mem_movq_and_self_xor(self) -> None:
        """A3b-PE walker decodes scalar f64 memory operands (yielding RIP-relative .rdata/.data
        relocations), reg-direct 64-bit MOVQ (66 REX.W 0F 6E/7E), and self-zeroing XORPS/XORPD
        (reg == rm), while failing closed on non-self XOR, MOVQ memory/32-bit, 0x11 reg-reg,
        and duplicate/conflicting/truncated forms."""
        import struct
        import subprocess
        from ubeloer_primitives.self_compiler.mom.pe_lifter import (
            _synthesize_pe_rip_relocs,
            _walk_pe_x86_64,
        )

        # 1. Positive sequence exercising all A3b forms + 4 RIP-relative f64 refs + trailing CALL
        seq = bytes.fromhex(
            "0f 57 c9"                   # xorps    xmm1, xmm1
            "45 0f 57 c0"                # xorps    xmm8, xmm8
            "66 0f 57 c0"                # xorpd    xmm0, xmm0
            "66 45 0f 57 ff"             # xorpd    xmm15, xmm15
            "66 48 0f 6e c1"             # movq     xmm0, rcx
            "66 4d 0f 6e c0"             # movq     xmm8, r8
            "66 48 0f 7e c0"             # movq     rax, xmm0
            "66 4d 0f 7e c1"             # movq     r9, xmm8
            "f2 0f 10 05 00 20 00 00"    # movsd    xmm0, [rip+0x2000]  (RIP #1)
            "f2 0f 11 05 08 20 00 00"    # movsd    [rip+0x2008], xmm0  (RIP #2)
            "f2 0f 58 00"                # addsd    xmm0, [rax]
            "f2 0f 5c 40 08"             # subsd    xmm0, [rax+8]
            "f2 0f 59 04 24"             # mulsd    xmm0, [rsp]
            "f2 0f 5e 05 10 20 00 00"    # divsd    xmm0, [rip+0x2010]  (RIP #3)
            "66 0f 2e 05 18 20 00 00"    # ucomisd  xmm0, [rip+0x2018]  (RIP #4)
            "f2 48 0f 2a 00"             # cvtsi2sd xmm0, [rax]
            "f2 48 0f 2c 00"             # cvttsd2si rax, [rax]
            "e8 10 00 00 00"             # call     +0x10
            "c3"                         # ret
        )
        events = list(_walk_pe_x86_64(seq))
        stops = [e for e in events if e[0] == "decode_stop"]
        self.assertEqual(stops, [], f"unexpected decode_stop in valid A3b sequence: {events}")
        insns = [e for e in events if e[0] == "insn"]
        self.assertEqual(len(insns), 19)
        self.assertEqual(insns[-1], ("insn", len(seq) - 1, len(seq), "term", None))
        rip_events = [e for e in events if e[0] == "rip_disp"]
        self.assertEqual(len(rip_events), 4)
        rel32_events = [e for e in events if e[0] == "rel32_branch"]
        self.assertEqual(len(rel32_events), 1)
        self.assertEqual(rel32_events[0][1], 0xE8)
        self.assertEqual(rel32_events[0][4], 0x10)

        # 2. All 4 RIP-relative scalar f64 operands synthesize PE data relocations
        relocs: Dict[int, object] = {}
        data_syms: Dict[int, int] = {}
        next_id = _synthesize_pe_rip_relocs(
            code=seq,
            text_rva=0x1000,
            fn_off=0,
            map_rva_to_data_addr=lambda rva: 0x04100000 + (rva - 0x3000) if 0x3000 <= rva < 0x4000 else None,
            relocs_by_sec_off=relocs,
            data_sym_addrs=data_syms,
            next_sym_id=1,
        )
        self.assertEqual(next_id, 5)
        self.assertEqual(len(relocs), 4)
        self.assertEqual(len(data_syms), 4)

        # 3. Fail-closed negative matrix for A3b boundaries
        bad_a3b = [
            ("movsd_store_reg_0x11", "f2 0f 11 c1"),
            ("movq_6e_mem_rax", "66 48 0f 6e 00"),
            ("movq_7e_mem_rax", "66 48 0f 7e 00"),
            ("movd_6e_32bit_no_rexw", "66 0f 6e c0"),
            ("movd_7e_32bit_no_rexw", "66 0f 7e c0"),
            ("movq_6e_dup_66", "66 66 48 0f 6e c0"),
            ("movq_7e_wrong_f2", "f2 48 0f 7e c0"),
            ("xorps_wrong_f2", "f2 0f 57 c0"),
            ("xorps_wrong_f3", "f3 0f 57 c0"),
            ("xorpd_dup_66", "66 66 0f 57 c0"),
            ("xorps_rex_w", "48 0f 57 c0"),
            ("xorps_rex_x", "42 0f 57 c0"),
            ("xorpd_rex_w", "66 48 0f 57 c0"),
            ("xorpd_rex_x", "66 42 0f 57 c0"),
            ("movsd_mem_dup_f2", "f2 f2 0f 10 00"),
            ("movsd_store_conflict_66_f2", "66 f2 0f 11 00"),
            ("mulsd_mem_trunc_disp", "f2 0f 59 05 00 10"),
            ("movq_trunc", "66 48 0f 6e"),
            ("xorps_trunc", "0f 57"),
        ]
        for label, hex_bytes in bad_a3b:
            with self.subTest(bad_a3b=label):
                evs = list(_walk_pe_x86_64(bytes.fromhex(hex_bytes)))
                self.assertEqual(evs, [("decode_stop", 0)], f"{label} must stop fail-closed at 0")

        # 4. End-to-end synthetic PE32+ differential parity: self-zero XORPS/XORPD, MOVQ xmm<->r64,
        #    RIP-relative .data load/store (MOVSD [rip] / MOVSD [rip], xmm / ADDSD [rip])
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        text_rva = 0x1000
        data_rva = 0x3000  # .text=0x1000, .edata=0x2000, .data=0x3000
        a3b_synth_code = (
            bytes.fromhex("0f 57 c0")                                               # 0x00: xorps xmm0, xmm0
            + bytes.fromhex("66 48 0f 6e c9")                                       # 0x03: movq xmm1, rcx
            + bytes.fromhex("f2 0f 58 05") + struct.pack("<i", data_rva - (text_rva + 0x10))        # 0x08: addsd xmm0, [rip+.data+0] (2.5)
            + bytes.fromhex("f2 0f 59 c1")                                          # 0x10: mulsd xmm0, xmm1
            + bytes.fromhex("f2 0f 11 05") + struct.pack("<i", (data_rva + 8) - (text_rva + 0x1C))  # 0x14: movsd [rip+.data+8], xmm0
            + bytes.fromhex("66 0f 57 c0")                                          # 0x1c: xorpd xmm0, xmm0
            + bytes.fromhex("f2 0f 10 05") + struct.pack("<i", (data_rva + 8) - (text_rva + 0x28))  # 0x20: movsd xmm0, [rip+.data+8]
            + bytes.fromhex("f2 48 0f 2a ca")                                       # 0x28: cvtsi2sd xmm1, rdx
            + bytes.fromhex("f2 0f 58 c1")                                          # 0x2d: addsd xmm0, xmm1
            + bytes.fromhex("f2 0f 58 05") + struct.pack("<i", (data_rva + 16) - (text_rva + 0x39)) # 0x31: addsd xmm0, [rip+.data+16] (1.5)
            + bytes.fromhex("66 48 0f 7e c0")                                       # 0x39: movq rax, xmm0
            + bytes.fromhex("c3")                                                   # 0x3e: ret
        )
        pe_synth = build_minimal_pe32plus(
            a3b_synth_code,
            exports={"pe_a3b_mem": 0},
            data_bytes=struct.pack("<ddd", 2.5, 0.0, 1.5),
        )
        crate_synth = lift_pe32plus_to_mom(pe_synth, module_name="pe_a3b_mem_synth")
        with tempfile.TemporaryDirectory(prefix="pe-a3b-synth-") as td:
            td_path = Path(td)
            for idx, (a_val, b_int) in enumerate(((4.0, 30), (-2.0, 10), (0.0, -5))):
                expected_bits = struct.unpack("<q", struct.pack("<d", 2.5 * a_val + float(b_int) + 1.5))[0]
                a_bits = struct.unpack("<q", struct.pack("<d", a_val))[0]
                with self.subTest(synth=(a_val, b_int)):
                    self.assertEqual(run_lifted_pe_function(crate_synth, "pe_a3b_mem", [a_bits, b_int]), expected_bits)
                    elf_lin = materialize_dropin_binary(
                        pe_synth, entry="pe_a3b_mem", args=[a_bits, b_int], module_name=f"pe_a3b_s_{idx}"
                    )
                    exe_p = td_path / f"pe_a3b_s_{idx}"
                    exe_p.write_bytes(elf_lin)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected_bits)

        # 5. Real clang + lld-link Win64 fp_dot_i64 DLL (.rdata double weights + xorps + mulsd/addsd [rip]):
        #    walker + RIP-reloc synthesis + full lift_pe32plus_to_mom + interpreter + native Linux ELF + MantleOS ELF.
        if shutil.which("clang") and shutil.which("lld-link"):
            src = r"""
#include <stdint.h>
int _fltused = 1;
static const double W[4] = {1.5, -2.0, 3.25, 0.75};
__declspec(dllexport) int64_t __cdecl fp_dot_i64(int64_t a, int64_t b, int64_t c, int64_t d) {
    double acc = (double)a * W[0] + (double)b * W[1] + (double)c * W[2] + (double)d * W[3] + 2.5;
    return (int64_t)acc;
}
"""
            with tempfile.TemporaryDirectory(prefix="pe-a3b-fpdot-") as td:
                td_path = Path(td)
                c_p = td_path / "fp_dot.c"
                o_p = td_path / "fp_dot.obj"
                d_p = td_path / "fp_dot.dll"
                c_p.write_text(src, encoding="utf-8")
                r1 = subprocess.run(
                    [
                        "clang", "--target=x86_64-pc-windows-msvc", "-O2",
                        "-fno-stack-protector", "-mno-stack-arg-probe", "-mno-avx", "-mno-fma",
                        "-c", str(c_p), "-o", str(o_p),
                    ],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r1.returncode, 0, r1.stderr)
                r2 = subprocess.run(
                    ["lld-link", "/DLL", "/NOENTRY", "/OPT:REF", f"/OUT:{d_p}", str(o_p)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r2.returncode, 0, r2.stderr)
                dll_bytes = d_p.read_bytes()
                img = parse_pe32plus(dll_bytes)
                text_sec = next(s for s in img.sections if s.is_executable)
                rdata_sec = next(s for s in img.sections if s.name == ".rdata")
                exp = next(e for e in img.exports if e.name == "fp_dot_i64")
                fn_off = exp.rva - text_sec.virtual_address
                # Slice fp_dot_i64 via .pdata when present, else to virtual_size (leaf fn)
                if img.pdata_bounds and exp.rva in img.pdata_bounds:
                    p_end = img.pdata_bounds[exp.rva] - text_sec.virtual_address
                else:
                    p_end = min(len(text_sec.data), text_sec.virtual_size)
                fn_bytes = text_sec.data[fn_off:p_end]
                evs = list(_walk_pe_x86_64(fn_bytes))
                self.assertEqual([e for e in evs if e[0] == "decode_stop"], [], f"fp_dot_i64 walker stopped: {evs}")
                rips = [e for e in evs if e[0] == "rip_disp"]
                self.assertGreaterEqual(len(rips), 4, f"expected >=4 .rdata float RIP refs, got {rips}")
                r_map: Dict[int, object] = {}
                d_syms: Dict[int, int] = {}
                rd_lo = rdata_sec.virtual_address
                rd_hi = rd_lo + max(rdata_sec.virtual_size, rdata_sec.raw_size)
                _synthesize_pe_rip_relocs(
                    code=fn_bytes,
                    text_rva=text_sec.virtual_address,
                    fn_off=fn_off,
                    map_rva_to_data_addr=lambda rva: 0x04100000 + (rva - rd_lo) if rd_lo <= rva < rd_hi else None,
                    relocs_by_sec_off=r_map,
                    data_sym_addrs=d_syms,
                    next_sym_id=1,
                )
                self.assertEqual(len(r_map), len(rips))

                # End-to-end lift + interpreter + materialized native Linux ELF + MantleOS ELF
                crate_dot = lift_pe32plus_to_mom(dll_bytes, module_name="win64_fp_dot")
                dot_cases = [
                    ((10, 2, 8, 4), 42),      # 15 - 4 + 26 + 3 + 2.5 = 42.5 -> 42
                    ((0, 0, 0, 0), 2),        # 2.5 -> 2
                    ((-4, -3, 2, 8), 15),     # -6 + 6 + 6.5 + 6 + 2.5 = 15.0 -> 15
                    ((100, 50, -20, 12), -3), # 150 - 100 - 65 + 9 + 2.5 = -3.5 -> -3
                ]
                for idx, (args, expected) in enumerate(dot_cases):
                    with self.subTest(fp_dot_i64=args):
                        self.assertEqual(run_lifted_pe_function(crate_dot, "fp_dot_i64", list(args)), expected)
                        elf_lin = materialize_dropin_binary(
                            dll_bytes, entry="fp_dot_i64", args=list(args), module_name=f"fp_dot_{idx}"
                        )
                        exe_p = td_path / f"fp_dot_{idx}"
                        exe_p.write_bytes(elf_lin)
                        exe_p.chmod(0o755)
                        proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                        self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

                elf_mos = materialize_dropin_binary(
                    dll_bytes, entry="fp_dot_i64", args=[10, 2, 8, 4], module_name="mos_fp_dot", os_profile="mantleos"
                )
                self.assertTrue(elf_mos.startswith(b"\x7fELF"))

    def test_pe32plus_walker_a4b_sqrtsd_reg_mem_and_fail_closed(self) -> None:
        """A4b-PE walker decodes SQRTSD (F2 [REX] 0F 51 /r) for reg-reg and m64 operands
        (yielding RIP-relative .rdata/.data relocations, ignoring no-SIB REX.X on memory,
        using REX.X for SIB index) and fails closed on REX.W, reg-direct REX.X, wrong/duplicate/
        conflicting legacy prefixes, and truncation."""
        import subprocess
        from ubeloer_primitives.self_compiler.mom.pe_lifter import (
            _synthesize_pe_rip_relocs,
            _walk_pe_x86_64,
        )

        # 1. Positive sequence covering reg-reg (low/extended), RIP-relative, base, no-SIB REX.X,
        #    SIB+REX.X+REX.B, disp8, plus trailing direct CALL and RET.
        seq = bytes.fromhex(
            "f2 0f 51 c0"                # sqrtsd xmm0, xmm0
            "f2 45 0f 51 f8"             # sqrtsd xmm15, xmm8
            "f2 0f 51 05 00 20 00 00"    # sqrtsd xmm0, [rip+0x2000]  (RIP #1)
            "f2 44 0f 51 00"             # sqrtsd xmm8, [rax]
            "f2 42 0f 51 00"             # sqrtsd xmm0, [rax] (no-SIB REX.X ignored per x86/ELF contract)
            "f2 43 0f 51 04 c8"          # sqrtsd xmm0, [r8+r9*8] (SIB + REX.X + REX.B)
            "f2 0f 51 40 08"             # sqrtsd xmm0, [rax+8]
            "e8 10 00 00 00"             # call   +0x10
            "c3"                         # ret
        )
        events = list(_walk_pe_x86_64(seq))
        stops = [e for e in events if e[0] == "decode_stop"]
        self.assertEqual(stops, [], f"unexpected decode_stop in valid SQRTSD sequence: {events}")
        insns = [e for e in events if e[0] == "insn"]
        self.assertEqual(len(insns), 9)
        self.assertEqual(insns[-1], ("insn", len(seq) - 1, len(seq), "term", None))
        rip_events = [e for e in events if e[0] == "rip_disp"]
        self.assertEqual(len(rip_events), 1)
        rel32_events = [e for e in events if e[0] == "rel32_branch"]
        self.assertEqual(len(rel32_events), 1)
        self.assertEqual(rel32_events[0][1], 0xE8)
        self.assertEqual(rel32_events[0][4], 0x10)

        # 2. RIP-relative SQRTSD memory operand synthesizes PE data relocation
        relocs: Dict[int, object] = {}
        data_syms: Dict[int, int] = {}
        next_id = _synthesize_pe_rip_relocs(
            code=seq,
            text_rva=0x1000,
            fn_off=0,
            map_rva_to_data_addr=lambda rva: 0x04100000 + (rva - 0x3000) if 0x3000 <= rva < 0x4000 else None,
            relocs_by_sec_off=relocs,
            data_sym_addrs=data_syms,
            next_sym_id=1,
        )
        self.assertEqual(next_id, 2)
        self.assertEqual(len(relocs), 1)
        self.assertEqual(len(data_syms), 1)

        # 3. Fail-closed negative matrix for SQRTSD boundaries
        bad_sqrtsd = [
            ("sqrtsd_rex_w_reg", "f2 48 0f 51 c0"),
            ("sqrtsd_rex_w_mem", "f2 48 0f 51 00"),
            ("sqrtsd_reg_rex_x", "f2 42 0f 51 c0"),
            ("sqrtsd_reg_rex_rx", "f2 46 0f 51 c0"),
            ("sqrtsd_dup_f2", "f2 f2 0f 51 c0"),
            ("sqrtps_no_prefix", "0f 51 c0"),
            ("sqrtpd_66", "66 0f 51 c0"),
            ("sqrtss_f3", "f3 0f 51 c0"),
            ("sqrtsd_conflict_66_f2", "66 f2 0f 51 c0"),
            ("sqrtsd_conflict_f2_66", "f2 66 0f 51 c0"),
            ("sqrtsd_lock_f0", "f0 f2 0f 51 c0"),
            ("sqrtsd_addr_67", "67 f2 0f 51 00"),
            ("sqrtsd_seg_fs", "64 f2 0f 51 c0"),
            ("sqrtsd_trunc_no_modrm", "f2 0f 51"),
            ("sqrtsd_trunc_rip", "f2 0f 51 05 00 10"),
        ]
        for label, hex_bytes in bad_sqrtsd:
            with self.subTest(bad_sqrtsd=label):
                evs = list(_walk_pe_x86_64(bytes.fromhex(hex_bytes)))
                self.assertEqual(evs, [("decode_stop", 0)], f"{label} must stop fail-closed at 0")

        # 4. End-to-end synthetic PE32+ SQRTSD (reg-reg + RIP-relative .data m64 + sNaN quieting)
        import struct
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        # pe_sqrtsd_mem(a_bits) -> movq xmm1, rcx; sqrtsd xmm1, xmm1; sqrtsd xmm0, [rip+.data+0] (16.0->4.0);
        #                          addsd xmm0, xmm1; movq rax, xmm0; ret
        text_rva = 0x1000
        data_rva = 0x3000  # .text=0x1000, .edata=0x2000, .data=0x3000
        disp_16 = data_rva - (text_rva + 0x11)
        sqrtsd_synth_code = (
            bytes.fromhex("66 48 0f 6e c9")                        # 0x00: movq xmm1, rcx
            + bytes.fromhex("f2 0f 51 c9")                         # 0x05: sqrtsd xmm1, xmm1
            + bytes.fromhex("f2 0f 51 05") + struct.pack("<i", disp_16)  # 0x09: sqrtsd xmm0, [rip+.data+0]
            + bytes.fromhex("f2 0f 58 c1")                         # 0x11: addsd xmm0, xmm1
            + bytes.fromhex("66 48 0f 7e c0")                      # 0x15: movq rax, xmm0
            + bytes.fromhex("c3")                                  # 0x1a: ret
        )
        pe_sqrt_synth = build_minimal_pe32plus(
            sqrtsd_synth_code,
            exports={"pe_sqrtsd_mem": 0},
            data_bytes=struct.pack("<d", 16.0),
        )
        crate_sqrt_synth = lift_pe32plus_to_mom(pe_sqrt_synth, module_name="pe_sqrtsd_synth")
        with tempfile.TemporaryDirectory(prefix="pe-a4b-synth-") as td:
            td_path = Path(td)
            for idx, (a_val, exp_val) in enumerate(((9.0, 7.0), (0.25, 4.5), (0.0, 4.0))):
                a_bits = struct.unpack("<q", struct.pack("<d", a_val))[0]
                exp_bits = struct.unpack("<q", struct.pack("<d", exp_val))[0]
                with self.subTest(sqrtsd_synth=a_val):
                    self.assertEqual(run_lifted_pe_function(crate_sqrt_synth, "pe_sqrtsd_mem", [a_bits]), exp_bits)
                    elf_lin = materialize_dropin_binary(
                        pe_sqrt_synth, entry="pe_sqrtsd_mem", args=[a_bits], module_name=f"pe_sqrt_s_{idx}"
                    )
                    exe_p = td_path / f"pe_sqrt_s_{idx}"
                    exe_p.write_bytes(elf_lin)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], exp_bits)

        # 5. High-level lift_pe32plus_to_mom fail-closed checks for unsupported SQRTSD forms
        high_level_bad_sqrt = [
            ("lift_sqrtsd_rex_w", "f2 48 0f 51 c0 c3"),
            ("lift_sqrtsd_reg_rex_x", "f2 42 0f 51 c0 c3"),
            ("lift_sqrtsd_dup_f2", "f2 f2 0f 51 c0 c3"),
            ("lift_sqrtpd_66", "66 0f 51 c0 c3"),
            ("lift_sqrtss_f3", "f3 0f 51 c0 c3"),
            ("lift_sqrtps_noprefix", "0f 51 c0 c3"),
        ]
        for label, hex_bytes in high_level_bad_sqrt:
            with self.subTest(lift_bad_sqrt=label):
                pe_bad = build_minimal_pe32plus(bytes.fromhex(hex_bytes), exports={"bad_sqrt": 0})
                with self.assertRaises(PeLiftError, msg=f"{label} must fail closed in lift_pe32plus_to_mom"):
                    lift_pe32plus_to_mom(pe_bad, module_name=label)

        # 6. Real clang -O2 -fno-math-errno + lld-link Win64 weighted L2-norm DLL containing SQRTSD:
        #    walker + full lift_pe32plus_to_mom + MOM interpreter == native Linux ELF + MantleOS ELF.
        if shutil.which("clang") and shutil.which("lld-link"):
            src = r"""
#include <stdint.h>
int _fltused = 1;
static const double W[4] = {1.5, -2.0, 3.0, 4.0};
__declspec(dllexport) int64_t __cdecl l2_norm_i64(int64_t a, int64_t b, int64_t c, int64_t d) {
    double v0 = (double)a * W[0];
    double v1 = (double)b * W[1];
    double v2 = (double)c * W[2];
    double v3 = (double)d * W[3];
    return (int64_t)__builtin_sqrt(v0 * v0 + v1 * v1 + v2 * v2 + v3 * v3);
}
"""
            with tempfile.TemporaryDirectory(prefix="pe-a4b-sqrtsd-") as td:
                td_path = Path(td)
                c_p = td_path / "l2_norm.c"
                o_p = td_path / "l2_norm.obj"
                d_p = td_path / "l2_norm.dll"
                c_p.write_text(src, encoding="utf-8")
                r1 = subprocess.run(
                    [
                        "clang", "--target=x86_64-pc-windows-msvc", "-O2",
                        "-fno-math-errno", "-fno-stack-protector", "-mno-stack-arg-probe",
                        "-mno-avx", "-mno-fma", "-fno-vectorize", "-fno-slp-vectorize",
                        "-c", str(c_p), "-o", str(o_p),
                    ],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r1.returncode, 0, r1.stderr)
                r2 = subprocess.run(
                    ["lld-link", "/DLL", "/NOENTRY", "/OPT:REF", f"/OUT:{d_p}", str(o_p)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r2.returncode, 0, r2.stderr)
                dll_bytes = d_p.read_bytes()
                img = parse_pe32plus(dll_bytes)
                text_sec = next(s for s in img.sections if s.is_executable)
                exp = next(e for e in img.exports if e.name == "l2_norm_i64")
                fn_off = exp.rva - text_sec.virtual_address
                if img.pdata_bounds and exp.rva in img.pdata_bounds:
                    p_end = img.pdata_bounds[exp.rva] - text_sec.virtual_address
                else:
                    p_end = min(len(text_sec.data), text_sec.virtual_size)
                fn_bytes = text_sec.data[fn_off:p_end]
                self.assertIn(b"\xf2\x0f\x51", fn_bytes, "expected clang to emit SQRTSD (F2 0F 51)")
                evs = list(_walk_pe_x86_64(fn_bytes))
                self.assertEqual([e for e in evs if e[0] == "decode_stop"], [], f"l2_norm_i64 stopped: {evs}")

                # End-to-end lift + interpreter + materialized native Linux ELF + MantleOS ELF
                crate_l2 = lift_pe32plus_to_mom(dll_bytes, module_name="win64_l2_norm")
                l2_cases = [
                    ((0, 0, 14, 0), 42),      # sqrt((14*3)^2) = 42
                    ((2, -2, 0, 0), 5),       # sqrt(3^2 + 4^2) = 5
                    ((2, 0, 4, 0), 12),       # sqrt(3^2 + 12^2) = sqrt(153) = 12.369 -> 12
                    ((0, 0, 0, 0), 0),        # sqrt(0.0) = 0
                ]
                for idx, (args, expected) in enumerate(l2_cases):
                    with self.subTest(l2_norm_i64=args):
                        self.assertEqual(run_lifted_pe_function(crate_l2, "l2_norm_i64", list(args)), expected)
                        elf_lin = materialize_dropin_binary(
                            dll_bytes, entry="l2_norm_i64", args=list(args), module_name=f"l2_norm_{idx}"
                        )
                        exe_p = td_path / f"l2_norm_{idx}"
                        exe_p.write_bytes(elf_lin)
                        exe_p.chmod(0o755)
                        proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                        self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

                elf_mos = materialize_dropin_binary(
                    dll_bytes, entry="l2_norm_i64", args=[0, 0, 14, 0], module_name="mos_l2_norm", os_profile="mantleos"
                )
                self.assertTrue(elf_mos.startswith(b"\x7fELF"))

    def test_pe32plus_walker_a5b_maxsd_minsd_reg_mem_and_fail_closed(self) -> None:
        """A5b-PE walker + RIP-reloc coverage for scalar f64 MAXSD (F2 0F 5F) and MINSD (F2 0F 5D),
        fail-closed negative matrix, and real Clang/lld-link Win64 ReLU+clamp DLL walker/reloc check."""
        from ubeloer_primitives.self_compiler.mom.pe_lifter import (
            _synthesize_pe_rip_relocs,
            _walk_pe_x86_64,
        )
        # 1. Valid MAXSD / MINSD sequence: reg-reg (low & high XMM8..15), [rax], [rbx+8],
        #    SIB with REX.X ([rax+r8*8+16]), non-SIB mem with ignored REX.X, and [rip+disp32]
        seq = bytes.fromhex(
            "f2 0f 5f c1"                # maxsd xmm0, xmm1
            "f2 45 0f 5f f8"             # maxsd xmm15, xmm8
            "f2 0f 5f 00"                # maxsd xmm0, [rax]
            "f2 0f 5f 43 08"             # maxsd xmm0, [rbx+8]
            "f2 42 0f 5f 44 c0 10"       # maxsd xmm0, [rax+r8*8+16] (REX.X valid on SIB)
            "f2 42 0f 5f 00"             # maxsd xmm0, [rax] (REX.X ignored on non-SIB mem)
            "f2 0f 5f 05 00 20 00 00"    # maxsd xmm0, [rip+0x2000]
            "f2 0f 5d c1"                # minsd xmm0, xmm1
            "f2 45 0f 5d f8"             # minsd xmm15, xmm8
            "f2 0f 5d 00"                # minsd xmm0, [rax]
            "f2 0f 5d 43 08"             # minsd xmm0, [rbx+8]
            "f2 42 0f 5d 44 c0 10"       # minsd xmm0, [rax+r8*8+16] (REX.X valid on SIB)
            "f2 42 0f 5d 00"             # minsd xmm0, [rax] (REX.X ignored on non-SIB mem)
            "f2 0f 5d 05 08 20 00 00"    # minsd xmm0, [rip+0x2008]
            "e8 10 00 00 00"             # call  +0x10
            "c3"                         # ret
        )
        events = list(_walk_pe_x86_64(seq))
        stops = [e for e in events if e[0] == "decode_stop"]
        self.assertEqual(stops, [], f"unexpected decode_stop in valid A5b MAXSD/MINSD sequence: {events}")
        insns = [e for e in events if e[0] == "insn"]
        self.assertEqual(len(insns), 16)
        self.assertEqual(insns[-1], ("insn", len(seq) - 1, len(seq), "term", None))
        rip_events = [e for e in events if e[0] == "rip_disp"]
        self.assertEqual(len(rip_events), 2)
        rel32_events = [e for e in events if e[0] == "rel32_branch"]
        self.assertEqual(len(rel32_events), 1)
        self.assertEqual(rel32_events[0][1], 0xE8)
        self.assertEqual(rel32_events[0][4], 0x10)

        # 2. Both RIP-relative MAXSD & MINSD operands synthesize PE data relocations
        relocs: Dict[int, object] = {}
        data_syms: Dict[int, int] = {}
        next_id = _synthesize_pe_rip_relocs(
            code=seq,
            text_rva=0x1000,
            fn_off=0,
            map_rva_to_data_addr=lambda rva: 0x04100000 + (rva - 0x3000) if 0x3000 <= rva < 0x4000 else None,
            relocs_by_sec_off=relocs,
            data_sym_addrs=data_syms,
            next_sym_id=1,
        )
        self.assertEqual(next_id, 3)
        self.assertEqual(len(relocs), 2)
        self.assertEqual(len(data_syms), 2)

        # 3. Fail-closed negative matrix for MAXSD (0x5F) and MINSD (0x5D)
        bad_a5b = [
            ("maxpd_66", "66 0f 5f c1"),
            ("minpd_66", "66 0f 5d c1"),
            ("maxss_f3", "f3 0f 5f c1"),
            ("minss_f3", "f3 0f 5d c1"),
            ("maxps_bare", "0f 5f c1"),
            ("minps_bare", "0f 5d c1"),
            ("maxsd_rex_w_reg", "f2 48 0f 5f c1"),
            ("minsd_rex_w_reg", "f2 48 0f 5d c1"),
            ("maxsd_rex_w_mem", "f2 48 0f 5f 00"),
            ("minsd_rex_w_mem", "f2 48 0f 5d 00"),
            ("maxsd_reg_rex_x", "f2 42 0f 5f c1"),
            ("minsd_reg_rex_x", "f2 42 0f 5d c1"),
            ("maxsd_dup_f2", "f2 f2 0f 5f c1"),
            ("minsd_dup_f2", "f2 f2 0f 5d c1"),
            ("maxsd_conflict_66_f2", "66 f2 0f 5f c1"),
            ("minsd_conflict_f3_f2", "f3 f2 0f 5d c1"),
            ("maxsd_trunc_modrm", "f2 0f 5f"),
            ("minsd_trunc_modrm", "f2 0f 5d"),
            ("maxsd_trunc_rip_disp", "f2 0f 5f 05 00 20"),
            ("minsd_trunc_rip_disp", "f2 0f 5d 05 00 20"),
        ]
        for label, hex_bytes in bad_a5b:
            with self.subTest(bad_a5b=label):
                evs = list(_walk_pe_x86_64(bytes.fromhex(hex_bytes)))
                self.assertEqual(evs, [("decode_stop", 0)], f"{label} must stop fail-closed at 0")

        # 4. Real clang -O2 -fno-math-errno + lld-link Win64 ReLU+clamp DLL:
        #    verify clang emits MAXSD (F2 0F 5F) and MINSD (F2 0F 5D), walker decodes cleanly
        #    with zero decode_stop, and RIP-relative .rdata constants synthesize relocations.
        if shutil.which("clang") and shutil.which("lld-link"):
            src = r"""
#include <stdint.h>
int _fltused = 1;
static const double W[4] = {1.5, 2.0, 3.0, 4.0};
__declspec(dllexport) int64_t __cdecl relu_clamp_l2_i64(int64_t a, int64_t b, int64_t c, int64_t d) {
    double v0 = (double)a * W[0]; if (v0 < 0.0) v0 = 0.0;
    double v1 = (double)b * W[1]; if (v1 < 0.0) v1 = 0.0;
    double v2 = (double)c * W[2]; if (v2 < 0.0) v2 = 0.0;
    double v3 = (double)d * W[3]; if (v3 < 0.0) v3 = 0.0;
    double norm = __builtin_sqrt(v0 * v0 + v1 * v1 + v2 * v2 + v3 * v3);
    if (norm > 42.0) norm = 42.0;
    return (int64_t)norm;
}
"""
            with tempfile.TemporaryDirectory(prefix="pe-a5b-maxmin-") as td:
                td_path = Path(td)
                c_p = td_path / "relu_clamp.c"
                o_p = td_path / "relu_clamp.obj"
                d_p = td_path / "relu_clamp.dll"
                c_p.write_text(src, encoding="utf-8")
                r1 = subprocess.run(
                    [
                        "clang", "--target=x86_64-pc-windows-msvc", "-O2",
                        "-fno-math-errno", "-fno-stack-protector", "-mno-stack-arg-probe",
                        "-mno-avx", "-mno-fma", "-fno-vectorize", "-fno-slp-vectorize",
                        "-c", str(c_p), "-o", str(o_p),
                    ],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r1.returncode, 0, r1.stderr)
                r2 = subprocess.run(
                    ["lld-link", "/DLL", "/NOENTRY", "/OPT:REF", f"/OUT:{d_p}", str(o_p)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r2.returncode, 0, r2.stderr)
                dll_bytes = d_p.read_bytes()
                img = parse_pe32plus(dll_bytes)
                text_sec = next(s for s in img.sections if s.is_executable)
                rdata_sec = next(s for s in img.sections if s.name == ".rdata")
                exp = next(e for e in img.exports if e.name == "relu_clamp_l2_i64")
                fn_off = exp.rva - text_sec.virtual_address
                if img.pdata_bounds and exp.rva in img.pdata_bounds:
                    p_end = img.pdata_bounds[exp.rva] - text_sec.virtual_address
                else:
                    p_end = min(len(text_sec.data), text_sec.virtual_size)
                fn_bytes = text_sec.data[fn_off:p_end]
                self.assertIn(b"\xf2\x0f\x5f", fn_bytes, "expected clang to emit MAXSD (F2 0F 5F)")
                self.assertIn(b"\xf2\x0f\x5d", fn_bytes, "expected clang to emit MINSD (F2 0F 5D)")
                self.assertIn(b"\xf2\x0f\x51", fn_bytes, "expected clang to emit SQRTSD (F2 0F 51)")
                evs = list(_walk_pe_x86_64(fn_bytes))
                self.assertEqual([e for e in evs if e[0] == "decode_stop"], [], f"relu_clamp_l2_i64 stopped: {evs}")
                r_map: Dict[int, object] = {}
                d_syms: Dict[int, int] = {}
                rd_lo = rdata_sec.virtual_address
                rd_hi = rd_lo + max(rdata_sec.virtual_size, rdata_sec.raw_size)
                _synthesize_pe_rip_relocs(
                    code=fn_bytes,
                    text_rva=text_sec.virtual_address,
                    fn_off=fn_off,
                    map_rva_to_data_addr=lambda rva: 0x04100000 + (rva - rd_lo) if rd_lo <= rva < rd_hi else None,
                    relocs_by_sec_off=r_map,
                    data_sym_addrs=d_syms,
                    next_sym_id=1,
                )
                self.assertGreaterEqual(len(r_map), 4, f"expected >=4 .rdata relocs, got {len(r_map)}")

                # End-to-end lift + MOM interpreter == materialized native Linux ELF + MantleOS ELF
                from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

                crate_rc = lift_pe32plus_to_mom(dll_bytes, module_name="win64_relu_clamp")
                rc_cases = [
                    ((0, 0, 20, 0), 42),       # norm=60.0 -> clamped to 42.0 via MINSD
                    ((2, 2, -10, -5), 5),      # negative lanes ReLU'd via MAXSD -> sqrt(3^2 + 4^2) = 5
                    ((-1, -2, -3, -4), 0),     # all lanes ReLU'd to 0.0
                    ((2, 0, 4, 0), 12),        # sqrt(3^2 + 12^2) = 12.369 -> 12
                ]
                for idx, (args, expected) in enumerate(rc_cases):
                    with self.subTest(relu_clamp_l2_i64=args):
                        self.assertEqual(run_lifted_pe_function(crate_rc, "relu_clamp_l2_i64", list(args)), expected)
                        elf_lin = materialize_dropin_binary(
                            dll_bytes, entry="relu_clamp_l2_i64", args=list(args), module_name=f"rc_{idx}"
                        )
                        exe_p = td_path / f"rc_{idx}"
                        exe_p.write_bytes(elf_lin)
                        exe_p.chmod(0o755)
                        proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                        self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

                elf_mos = materialize_dropin_binary(
                    dll_bytes, entry="relu_clamp_l2_i64", args=[0, 0, 20, 0], module_name="mos_rc", os_profile="mantleos"
                )
                self.assertTrue(elf_mos.startswith(b"\x7fELF"))

        # 5. Synthetic Win64 PE32+ MAXSD/MINSD (reg-reg + RIP-relative .data) differential parity:
        #    orderings, +0.0/-0.0 ties, and qNaN/sNaN exact bit preservation across interpreter & native ELF.
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        text_rva = 0x1000
        data_rva = 0x3000  # .text=0x1000, .edata=0x2000, .data=0x3000
        # fn(rcx=a_bits, rdx=b_bits):
        #   xmm0 = movq rcx; xmm1 = movq rdx
        #   maxsd xmm0, [rip+.data+0]   (floor = -0.0)
        #   minsd xmm0, xmm1            (upper = b_bits)
        #   movq rax, xmm0; ret
        synth_code = (
            bytes.fromhex("66 48 0f 6e c1")                                        # 0x00: movq xmm0, rcx
            + bytes.fromhex("66 48 0f 6e ca")                                      # 0x05: movq xmm1, rdx
            + bytes.fromhex("f2 0f 5f 05") + struct.pack("<i", data_rva - (text_rva + 0x12))  # 0x0a: maxsd xmm0, [rip+.data+0]
            + bytes.fromhex("f2 0f 5d c1")                                         # 0x12: minsd xmm0, xmm1
            + bytes.fromhex("66 48 0f 7e c0")                                      # 0x16: movq rax, xmm0
            + bytes.fromhex("c3")                                                  # 0x1b: ret
        )
        neg_zero_u = 0x8000000000000000
        pos_zero_u = 0x0000000000000000
        qnan_u = 0x7FF8000000000123
        snan_u = 0x7FF0000000000001
        pe_synth = build_minimal_pe32plus(
            synth_code,
            exports={"pe_maxmin_mem": 0},
            data_bytes=struct.pack("<Q", neg_zero_u),
        )
        crate_synth = lift_pe32plus_to_mom(pe_synth, module_name="pe_maxmin_mem_synth")

        def _f64_u(v: float) -> int:
            return struct.unpack("<Q", struct.pack("<d", v))[0]

        def _s64(u: int) -> int:
            return struct.unpack("<q", struct.pack("<Q", u))[0]

        synth_cases = [
            ("clamp_mid", _f64_u(3.5), _f64_u(10.0), _f64_u(3.5)),
            ("clamp_hi", _f64_u(25.0), _f64_u(10.0), _f64_u(10.0)),
            ("clamp_neg_to_neg0", _f64_u(-5.0), _f64_u(10.0), neg_zero_u),
            ("tie_pos0_neg0_then_pos0", pos_zero_u, pos_zero_u, pos_zero_u),
            ("tie_pos0_neg0_then_neg0", pos_zero_u, neg_zero_u, neg_zero_u),
            ("qnan_a_selects_neg0", qnan_u, _f64_u(10.0), neg_zero_u),
            ("qnan_b_preserved", _f64_u(3.5), qnan_u, qnan_u),
            ("snan_b_preserved", _f64_u(3.5), snan_u, snan_u),
        ]
        with tempfile.TemporaryDirectory(prefix="pe-a5b-synth-") as td:
            td_path = Path(td)
            for idx, (label, a_u, b_u, exp_u) in enumerate(synth_cases):
                with self.subTest(synth_maxmin=label):
                    got_interp = run_lifted_pe_function(crate_synth, "pe_maxmin_mem", [_s64(a_u), _s64(b_u)])
                    self.assertEqual(got_interp & 0xFFFFFFFFFFFFFFFF, exp_u)
                    elf_lin = materialize_dropin_binary(
                        pe_synth, entry="pe_maxmin_mem", args=[_s64(a_u), _s64(b_u)], module_name=f"pe_mm_{idx}"
                    )
                    exe_p = td_path / f"pe_mm_{idx}"
                    exe_p.write_bytes(elf_lin)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<Q", proc.stdout)[0], exp_u)

        # 6. High-level lift_pe32plus_to_mom fail-closed checks for unsupported MAXSD/MINSD encodings
        high_level_bad_mm = [
            ("lift_maxpd_66", "66 0f 5f c1 c3"),
            ("lift_minpd_66", "66 0f 5d c1 c3"),
            ("lift_maxss_f3", "f3 0f 5f c1 c3"),
            ("lift_minss_f3", "f3 0f 5d c1 c3"),
            ("lift_maxps_bare", "0f 5f c1 c3"),
            ("lift_minps_bare", "0f 5d c1 c3"),
            ("lift_maxsd_rex_w", "f2 48 0f 5f c1 c3"),
            ("lift_minsd_reg_rex_x", "f2 42 0f 5d c1 c3"),
            ("lift_maxsd_dup_f2", "f2 f2 0f 5f c1 c3"),
        ]
        for label, hex_bytes in high_level_bad_mm:
            with self.subTest(lift_bad_maxmin=label):
                pe_bad = build_minimal_pe32plus(bytes.fromhex(hex_bytes), exports={"bad_mm": 0})
                with self.assertRaises(PeLiftError, msg=f"{label} must fail closed in lift_pe32plus_to_mom"):
                    lift_pe32plus_to_mom(pe_bad, module_name=label)

    def test_pe32plus_walker_a6_movaps_movapd_reg_and_fail_closed(self) -> None:
        """A6-PE walker coverage for reg-direct MOVAPS (0F 28 /r) and MOVAPD (66 0F 28 /r)
        under the closed-subset scalar-f64 upper-lane [127:64] unobservability invariant,
        fail-closed negative matrix, and real Clang/lld-link Win64 per-lane clamped ReLU DLL."""
        from ubeloer_primitives.self_compiler.mom.pe_lifter import (
            _synthesize_pe_rip_relocs,
            _walk_pe_x86_64,
        )

        # 1. Valid reg-direct MOVAPS / MOVAPD sequence: low/high XMM0..15, empty REX 0x40,
        #    mod==3 rm==4 (XMM4, no SIB), self-copy, followed by call rel32 + ret.
        seq = bytes.fromhex(
            "0f 28 c1"             # movaps xmm0, xmm1
            "66 0f 28 c1"          # movapd xmm0, xmm1
            "45 0f 28 f8"          # movaps xmm15, xmm8
            "66 45 0f 28 f8"       # movapd xmm15, xmm8
            "40 0f 28 c1"          # movaps xmm0, xmm1 (empty REX 0x40)
            "66 40 0f 28 c1"       # movapd xmm0, xmm1 (empty REX 0x40)
            "0f 28 c4"             # movaps xmm0, xmm4 (mod==3 rm==4 -> XMM4, no SIB)
            "66 0f 28 e4"          # movapd xmm4, xmm4 (self-copy rm==4)
            "0f 28 c0"             # movaps xmm0, xmm0
            "66 45 0f 28 ff"       # movapd xmm15, xmm15
            "e8 10 00 00 00"       # call +0x10
            "c3"                   # ret
        )
        events = list(_walk_pe_x86_64(seq))
        stops = [e for e in events if e[0] == "decode_stop"]
        self.assertEqual(stops, [], f"unexpected decode_stop in valid A6 MOVAPS/MOVAPD sequence: {events}")
        self.assertEqual([e for e in events if e[0] == "rip_disp"], [], "reg-direct 0F 28 must never emit rip_disp")
        insns = [e for e in events if e[0] == "insn"]
        self.assertEqual(len(insns), 12)
        self.assertEqual(insns[-1], ("insn", len(seq) - 1, len(seq), "term", None))
        rel32_events = [e for e in events if e[0] == "rel32_branch"]
        self.assertEqual(len(rel32_events), 1)
        self.assertEqual(rel32_events[0][1], 0xE8)
        self.assertEqual(rel32_events[0][4], 0x10)

        # 2. Fail-closed negative matrix: memory forms (mod!=3), 0x29, wrong/dup prefixes,
        #    REX.W, REX.X, REX-before-66, dup REX, and truncated ModRM.
        bad_a6 = [
            ("movaps_mem_rax", "0f 28 00"),
            ("movapd_mem_rax", "66 0f 28 00"),
            ("movaps_mem_rip", "0f 28 05 00 20 00 00"),
            ("movapd_mem_rip", "66 0f 28 05 00 20 00 00"),
            ("movaps_mem_sib", "0f 28 04 20"),
            ("movaps_29_reg", "0f 29 c1"),
            ("movapd_29_reg", "66 0f 29 c1"),
            ("movaps_29_mem", "0f 29 00"),
            ("movapd_29_mem", "66 0f 29 00"),
            ("movaps_f2_prefix", "f2 0f 28 c1"),
            ("movaps_f3_prefix", "f3 0f 28 c1"),
            ("movaps_f0_lock", "f0 0f 28 c1"),
            ("movapd_dup_66", "66 66 0f 28 c1"),
            ("movapd_conflict_66_f2", "66 f2 0f 28 c1"),
            ("movapd_conflict_f3_66", "f3 66 0f 28 c1"),
            ("movaps_fs_prefix", "64 0f 28 c1"),
            ("movaps_rex_w", "48 0f 28 c1"),
            ("movapd_rex_w", "66 48 0f 28 c1"),
            ("movaps_rex_x", "42 0f 28 c1"),
            ("movapd_rex_x", "66 42 0f 28 c1"),
            ("movapd_rex_before_66", "40 66 0f 28 c1"),
            ("movaps_dup_rex", "40 40 0f 28 c1"),
            ("movaps_trunc_modrm", "0f 28"),
            ("movapd_trunc_modrm", "66 0f 28"),
        ]
        for label, hex_bytes in bad_a6:
            with self.subTest(bad_a6=label):
                evs = list(_walk_pe_x86_64(bytes.fromhex(hex_bytes)))
                self.assertEqual(evs, [("decode_stop", 0)], f"{label} must stop fail-closed at 0 without rip_disp")

        # 3. Real clang -O2 -fno-math-errno + lld-link Win64 multi-lane per-lane clamped ReLU DLL:
        #    verifies clang emits MOVAPD (66 0F 28) alongside MAXSD/MINSD/SQRTSD, walker decodes
        #    cleanly with zero decode_stop, and .rdata RIP relocations synthesize cleanly.
        if shutil.which("clang") and shutil.which("lld-link"):
            src = r"""
#include <stdint.h>
int _fltused = 1;
static const double W[4] = {1.5, 2.0, 3.0, 4.0};
__declspec(dllexport) int64_t __cdecl relu_clamp4_l2_i64(int64_t a, int64_t b, int64_t c, int64_t d) {
    double v0 = (double)a * W[0]; if (v0 < 0.0) v0 = 0.0; if (v0 > 50.0) v0 = 50.0;
    double v1 = (double)b * W[1]; if (v1 < 0.0) v1 = 0.0; if (v1 > 50.0) v1 = 50.0;
    double v2 = (double)c * W[2]; if (v2 < 0.0) v2 = 0.0; if (v2 > 50.0) v2 = 50.0;
    double v3 = (double)d * W[3]; if (v3 < 0.0) v3 = 0.0; if (v3 > 50.0) v3 = 50.0;
    return (int64_t)__builtin_sqrt(v0 * v0 + v1 * v1 + v2 * v2 + v3 * v3);
}
"""
            with tempfile.TemporaryDirectory(prefix="pe-a6-movapd-") as td:
                td_path = Path(td)
                c_p = td_path / "relu_clamp4.c"
                o_p = td_path / "relu_clamp4.obj"
                d_p = td_path / "relu_clamp4.dll"
                c_p.write_text(src, encoding="utf-8")
                r1 = subprocess.run(
                    [
                        "clang", "--target=x86_64-pc-windows-msvc", "-O2",
                        "-fno-math-errno", "-fno-stack-protector", "-mno-stack-arg-probe",
                        "-mno-avx", "-mno-fma", "-fno-vectorize", "-fno-slp-vectorize",
                        "-c", str(c_p), "-o", str(o_p),
                    ],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r1.returncode, 0, r1.stderr)
                r2 = subprocess.run(
                    ["lld-link", "/DLL", "/NOENTRY", "/OPT:REF", f"/OUT:{d_p}", str(o_p)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r2.returncode, 0, r2.stderr)
                dll_bytes = d_p.read_bytes()
                img = parse_pe32plus(dll_bytes)
                text_sec = next(s for s in img.sections if s.is_executable)
                rdata_sec = next(s for s in img.sections if s.name == ".rdata")
                exp = next(e for e in img.exports if e.name == "relu_clamp4_l2_i64")
                fn_off = exp.rva - text_sec.virtual_address
                if img.pdata_bounds and exp.rva in img.pdata_bounds:
                    p_end = img.pdata_bounds[exp.rva] - text_sec.virtual_address
                else:
                    p_end = min(len(text_sec.data), text_sec.virtual_size)
                fn_bytes = text_sec.data[fn_off:p_end]
                self.assertIn(b"\x66\x0f\x28", fn_bytes, "expected clang to emit MOVAPD (66 0F 28)")
                self.assertIn(b"\xf2\x0f\x5f", fn_bytes, "expected clang to emit MAXSD (F2 0F 5F)")
                self.assertIn(b"\xf2\x0f\x5d", fn_bytes, "expected clang to emit MINSD (F2 0F 5D)")
                self.assertIn(b"\xf2\x0f\x51", fn_bytes, "expected clang to emit SQRTSD (F2 0F 51)")
                evs = list(_walk_pe_x86_64(fn_bytes))
                self.assertEqual([e for e in evs if e[0] == "decode_stop"], [], f"relu_clamp4_l2_i64 stopped: {evs}")
                r_map: Dict[int, object] = {}
                d_syms: Dict[int, int] = {}
                rd_lo = rdata_sec.virtual_address
                rd_hi = rd_lo + max(rdata_sec.virtual_size, rdata_sec.raw_size)
                _synthesize_pe_rip_relocs(
                    code=fn_bytes,
                    text_rva=text_sec.virtual_address,
                    fn_off=fn_off,
                    map_rva_to_data_addr=lambda rva: 0x04100000 + (rva - rd_lo) if rd_lo <= rva < rd_hi else None,
                    relocs_by_sec_off=r_map,
                    data_sym_addrs=d_syms,
                    next_sym_id=1,
                )
                self.assertGreaterEqual(len(r_map), 4, f"expected >=4 .rdata relocs, got {len(r_map)}")

                # End-to-end Win64 PE lift + MOM interpreter == materialized native Linux ELF + MantleOS ELF
                # (exercises MOVAPD + all-6-volatile-XMM0..5 Win64 GPR20 spill fallback + MAXSD + MINSD + SQRTSD)
                from ubeloer_primitives.self_compiler.mom.microop import MicroopKind, PhysReg, RegClass
                from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary
                from ubeloer_primitives.self_compiler.mom.native_materialize import (
                    MANTLEOS_CODE_VADDR,
                    MANTLEOS_LOAD_LIMIT,
                    MANTLEOS_UBMETA_NOTE,
                )

                crate_rc4 = lift_pe32plus_to_mom(dll_bytes, module_name="win64_relu_clamp4")
                gpr20 = PhysReg(RegClass.GPR, 20)
                rc4_fn = next(
                    fn for mod in crate_rc4.modules for fn in mod.functions if fn.name == "relu_clamp4_l2_i64"
                )
                gpr20_saves = sum(
                    1
                    for m in rc4_fn.microops
                    if m.kind is MicroopKind.MOVQ_FROM_XMM
                    and len(m.operands) >= 2
                    and m.operands[0].tag == "reg"
                    and m.operands[0].value == gpr20
                )
                gpr20_restores = sum(
                    1
                    for m in rc4_fn.microops
                    if m.kind is MicroopKind.MOVQ_TO_XMM
                    and len(m.operands) >= 2
                    and m.operands[1].tag == "reg"
                    and m.operands[1].value == gpr20
                )
                self.assertGreaterEqual(
                    gpr20_saves, 1, "expected relu_clamp4_l2_i64 to trigger Win64 GPR20 spill fallback"
                )
                self.assertEqual(
                    gpr20_saves, gpr20_restores,
                    f"unbalanced GPR20 save/restore counts: saves={gpr20_saves} restores={gpr20_restores}",
                )
                rc4_cases = [
                    ((0, 0, 20, 0), 50),       # lane2=60.0 clamped to 50.0 -> sqrt(50^2) = 50
                    ((2, 2, -10, -5), 5),      # negative lanes ReLU'd -> sqrt(3^2 + 4^2) = 5
                    ((-1, -2, -3, -4), 0),     # all lanes ReLU'd to 0.0 -> 0
                    ((100, 100, 0, 0), 70),    # two lanes clamped to 50.0 -> sqrt(5000) = 70.71 -> 70
                ]
                for idx, (args, expected) in enumerate(rc4_cases):
                    with self.subTest(relu_clamp4_l2_i64=args):
                        self.assertEqual(run_lifted_pe_function(crate_rc4, "relu_clamp4_l2_i64", list(args)), expected)
                        elf_lin = materialize_dropin_binary(
                            dll_bytes, entry="relu_clamp4_l2_i64", args=list(args), module_name=f"rc4_{idx}"
                        )
                        exe_p = td_path / f"rc4_{idx}"
                        exe_p.write_bytes(elf_lin)
                        exe_p.chmod(0o755)
                        proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                        self.assertEqual(proc.returncode, 0, proc.stderr)
                        self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

                # Validate MantleOS ELF profile structure (ABI note + admitted load/entry window);
                # actual QEMU guest execution is verified separately by the guest gate.
                elf_mos = materialize_dropin_binary(
                    dll_bytes, entry="relu_clamp4_l2_i64", args=[0, 0, 20, 0], module_name="mos_rc4", os_profile="mantleos"
                )
                self.assertTrue(elf_mos.startswith(b"\x7fELF"))
                self.assertGreaterEqual(len(elf_mos), 64)
                e_entry, e_phoff = struct.unpack_from("<QQ", elf_mos, 24)
                e_phentsize, e_phnum = struct.unpack_from("<HH", elf_mos, 54)
                self.assertEqual(e_phentsize, 56)
                self.assertGreaterEqual(e_phnum, 1)
                self.assertLessEqual(e_phoff + e_phentsize * e_phnum, len(elf_mos))
                self.assertGreaterEqual(e_entry, MANTLEOS_CODE_VADDR)
                self.assertLess(e_entry, MANTLEOS_LOAD_LIMIT)
                load_count = 0
                found_ubmeta = False
                entry_in_exec_load = False
                for ph_i in range(e_phnum):
                    ph_off = e_phoff + ph_i * e_phentsize
                    p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = struct.unpack_from(
                        "<IIQQQQQQ", elf_mos, ph_off
                    )
                    if p_type == 1:  # PT_LOAD
                        load_count += 1
                        self.assertLessEqual(p_offset + p_filesz, len(elf_mos))
                        self.assertLessEqual(p_filesz, p_memsz)
                        self.assertGreaterEqual(p_vaddr, MANTLEOS_CODE_VADDR)
                        self.assertLessEqual(p_vaddr + p_memsz, MANTLEOS_LOAD_LIMIT)
                        if (p_flags & 1) and (p_vaddr <= e_entry < p_vaddr + p_memsz):
                            entry_in_exec_load = True
                    elif p_type == 4:  # PT_NOTE
                        self.assertLessEqual(p_offset + p_filesz, len(elf_mos))
                        note_raw = elf_mos[p_offset : p_offset + p_filesz]
                        if note_raw == MANTLEOS_UBMETA_NOTE:
                            found_ubmeta = True
                self.assertGreaterEqual(load_count, 1, "expected >=1 PT_LOAD segment in MantleOS ELF")
                self.assertTrue(entry_in_exec_load, "expected e_entry inside an executable PT_LOAD segment")
                self.assertTrue(found_ubmeta, "expected MANTLEOS_UBMETA_NOTE PT_NOTE in MantleOS ELF")

        # 4. Synthetic Win64 PE32+ reg-direct MOVAPS/MOVAPD low-64 differential parity
        #    (-0.0, qNaN, sNaN, normal) + RFLAGS preservation across MOVAPS/MOVAPD.
        from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

        movap_code = bytes.fromhex(
            "66 48 0f 6e c1"       # movq xmm0, rcx
            "0f 28 c8"             # movaps xmm1, xmm0
            "66 0f 28 d1"          # movapd xmm2, xmm1
            "48 83 fa 09"          # cmp rdx, 9
            "0f 28 da"             # movaps xmm3, xmm2 (must preserve RFLAGS)
            "66 0f 28 c3"          # movapd xmm0, xmm3 (must preserve RFLAGS)
            "74 06"                # je +6
            "66 48 0f 7e c0"       # movq rax, xmm0
            "c3"                   # ret
            "66 48 0f 7e c0"       # movq rax, xmm0
            "48 83 f0 01"          # xor rax, 1 (proves ZF=1 survived MOVAPS/MOVAPD)
            "c3"                   # ret
        )
        pe_movap = build_minimal_pe32plus(movap_code, exports={"pe_movap_rt": 0})
        crate_movap = lift_pe32plus_to_mom(pe_movap, module_name="pe_movap_synth")

        def _s64(u: int) -> int:
            return struct.unpack("<q", struct.pack("<Q", u))[0]

        with tempfile.TemporaryDirectory(prefix="pe-a6-movap-") as td:
            td_path = Path(td)
            for idx, (label, bits, flag_arg, xor_mask) in enumerate((
                ("neg_zero_ne", 0x8000000000000000, 10, 0),
                ("qnan_ne", 0x7FF8000000000123, 10, 0),
                ("snan_ne", 0x7FF0000000000001, 10, 0),
                ("normal_eq", 0x4045000000000000, 9, 1),
            )):
                with self.subTest(synth_movap=label):
                    exp_u = bits ^ xor_mask
                    got_i = run_lifted_pe_function(crate_movap, "pe_movap_rt", [_s64(bits), flag_arg])
                    self.assertEqual(got_i & 0xFFFFFFFFFFFFFFFF, exp_u)
                    elf_lin = materialize_dropin_binary(
                        pe_movap, entry="pe_movap_rt", args=[_s64(bits), flag_arg], module_name=f"movap_{idx}"
                    )
                    exe_p = td_path / f"movap_{idx}"
                    exe_p.write_bytes(elf_lin)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<Q", proc.stdout)[0], exp_u)

        # 5. Synthetic Win64 PE32+ all-6-volatile-XMM0..5-live memory-FP spill regression:
        #    all XMM0..5 hold live doubles, then ADDSD xmm0, [rip+.data+0] + UCOMISD xmm1, [rip+.data+8]
        #    trigger the Win64 GPR20 spill fallback while preserving XMM0..5 and UCOMISD flags.
        text_rva = 0x1000
        data_rva = 0x3000  # .text=0x1000, .edata=0x2000, .data=0x3000
        # Load XMM0..5 from rcx/rdx/r8/r9 + movapd copies, add [rip+.data+0] (10.0) into xmm0,
        # ucomisd xmm1, [rip+.data+8] (5.0), jb +add_bonus, sum all 6 live XMMs -> int64.
        all6_code = (
            bytes.fromhex("f2 48 0f 2a c1")                                        # 0x00: cvtsi2sd xmm0, rcx
            + bytes.fromhex("f2 48 0f 2a ca")                                      # 0x05: cvtsi2sd xmm1, rdx
            + bytes.fromhex("f2 49 0f 2a d0")                                      # 0x0a: cvtsi2sd xmm2, r8
            + bytes.fromhex("f2 49 0f 2a d9")                                      # 0x0f: cvtsi2sd xmm3, r9
            + bytes.fromhex("66 0f 28 e0")                                         # 0x14: movapd xmm4, xmm0
            + bytes.fromhex("66 0f 28 e9")                                         # 0x18: movapd xmm5, xmm1
            + bytes.fromhex("f2 0f 58 05") + struct.pack("<i", data_rva - (text_rva + 0x24))        # 0x1c: addsd xmm0, [rip+.data+0]
            + bytes.fromhex("66 0f 2e 0d") + struct.pack("<i", (data_rva + 8) - (text_rva + 0x2c))  # 0x24: ucomisd xmm1, [rip+.data+8]
            + bytes.fromhex("73 04")                                               # 0x2c: jae +4 (skip addsd xmm0, xmm5)
            + bytes.fromhex("f2 0f 58 c5")                                         # 0x2e: addsd xmm0, xmm5
            + bytes.fromhex("f2 0f 58 c1")                                         # 0x32: addsd xmm0, xmm1
            + bytes.fromhex("f2 0f 58 c2")                                         # 0x36: addsd xmm0, xmm2
            + bytes.fromhex("f2 0f 58 c3")                                         # 0x3a: addsd xmm0, xmm3
            + bytes.fromhex("f2 0f 58 c4")                                         # 0x3e: addsd xmm0, xmm4
            + bytes.fromhex("f2 0f 58 c5")                                         # 0x42: addsd xmm0, xmm5
            + bytes.fromhex("f2 48 0f 2c c0")                                      # 0x46: cvttsd2si rax, xmm0
            + bytes.fromhex("c3")                                                  # 0x4b: ret
        )
        pe_all6 = build_minimal_pe32plus(
            all6_code,
            exports={"pe_all6_spill": 0},
            data_bytes=struct.pack("<dd", 10.0, 5.0),
        )
        crate_all6 = lift_pe32plus_to_mom(pe_all6, module_name="pe_all6_spill_synth")
        with tempfile.TemporaryDirectory(prefix="pe-a6-all6-") as td:
            td_path = Path(td)
            for idx, (args, expected) in enumerate((
                # rdx=2 < 5.0 -> jb taken (bonus +2): (1+10) + 2 + 2 + 3 + 4 + 1 + 2 = 25
                ([1, 2, 3, 4], 25),
                # rdx=6 >= 5.0 -> jae taken (no bonus): (1+10) + 6 + 3 + 4 + 1 + 6 = 31
                ([1, 6, 3, 4], 31),
            )):
                with self.subTest(all6_spill=args):
                    self.assertEqual(run_lifted_pe_function(crate_all6, "pe_all6_spill", args), expected)
                    elf_lin = materialize_dropin_binary(
                        pe_all6, entry="pe_all6_spill", args=args, module_name=f"all6_{idx}"
                    )
                    exe_p = td_path / f"all6_{idx}"
                    exe_p.write_bytes(elf_lin)
                    exe_p.chmod(0o755)
                    proc = subprocess.run([str(exe_p)], capture_output=True, timeout=10)
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

        # 6. High-level lift_pe32plus_to_mom fail-closed checks for unsupported MOVAPS/MOVAPD forms
        high_level_bad_a6 = [
            ("lift_movaps_mem_rax", "0f 28 00 c3"),
            ("lift_movapd_mem_rax", "66 0f 28 00 c3"),
            ("lift_movaps_29_reg", "0f 29 c1 c3"),
            ("lift_movapd_29_reg", "66 0f 29 c1 c3"),
            ("lift_movaps_f2", "f2 0f 28 c1 c3"),
            ("lift_movaps_f3", "f3 0f 28 c1 c3"),
            ("lift_movaps_f0", "f0 0f 28 c1 c3"),
            ("lift_movapd_dup_66", "66 66 0f 28 c1 c3"),
            ("lift_movaps_rex_w", "48 0f 28 c1 c3"),
            ("lift_movapd_rex_x", "66 42 0f 28 c1 c3"),
        ]
        for label, hex_bytes in high_level_bad_a6:
            with self.subTest(lift_bad_a6=label):
                pe_bad = build_minimal_pe32plus(bytes.fromhex(hex_bytes), exports={"bad_a6": 0})
                with self.assertRaises(PeLiftError, msg=f"{label} must fail closed in lift_pe32plus_to_mom"):
                    lift_pe32plus_to_mom(pe_bad, module_name=label)

    def test_pe_a7_bitwise_f64_walker_and_reloc_fail_closed(self) -> None:
        """A7-PE staged walker/RIP-reloc coverage for scalar-f64 bitwise ops:
        ANDPS/ANDPD (0F 54 / 66 0F 54), ORPS/ORPD (0F 56 / 66 0F 56),
        XORPS/XORPD (0F 57 / 66 0F 57), reg-direct and memory (SIB w/ REX.X + RIP-relative).
        The high-level PE lift accepts the reviewed x86-64 Windows forms and preserves
        fail-closed behavior for unsupported opcodes and encodings.
        """
        from ubeloer_primitives.self_compiler.mom.pe_lifter import (
            _synthesize_pe_rip_relocs,
            _walk_pe_x86_64,
        )

        # 1. Synthetic walker positive matrix: reg-direct (incl. non-self & REX.R/B),
        #    memory [rax], [rbx+disp8], SIB with REX.X, and RIP-relative [rip+disp32].
        pos_cases = [
            # Reg-direct (0 prefix and single 66, incl. non-self and high XMM8..15)
            ("andps_reg", "0f 54 c1", False),
            ("andpd_reg", "66 0f 54 c1", False),
            ("andps_reg_rex_rb", "45 0f 54 c1", False),
            ("andpd_reg_rex_r", "66 44 0f 54 c1", False),
            ("orps_reg", "0f 56 c1", False),
            ("orpd_reg", "66 0f 56 c1", False),
            ("orps_reg_rex_b", "41 0f 56 c1", False),
            ("orpd_reg_rex_rb", "66 45 0f 56 ff", False),
            ("xorps_self", "0f 57 c0", False),
            ("xorps_non_self", "0f 57 c1", False),
            ("xorps_non_self_rex_r", "44 0f 57 c0", False),
            ("xorps_non_self_rex_b", "41 0f 57 c0", False),
            ("xorpd_non_self", "66 0f 57 c1", False),
            ("xorpd_non_self_rex", "66 44 0f 57 c0", False),
            # Memory operands: [rax], [rbx+0x10], SIB with REX.X (r9 index)
            ("andps_mem_rax", "0f 54 00", False),
            ("andpd_mem_disp8", "66 0f 54 43 10", False),
            ("andps_sib_rex_x", "42 0f 54 04 c8", False),
            ("orps_mem_rax", "0f 56 00", False),
            ("orpd_sib_rex_x", "66 42 0f 56 04 c8", False),
            ("xorps_mem_rax", "0f 57 00", False),
            ("xorpd_mem_rax", "66 0f 57 00", False),
            ("xorpd_sib_rex_rx", "66 46 0f 57 04 c8", False),
            # RIP-relative [rip+0x100]
            ("andps_rip", "0f 54 05 00 01 00 00", True),
            ("andpd_rip", "66 0f 54 05 00 01 00 00", True),
            ("orps_rip", "0f 56 05 00 01 00 00", True),
            ("orpd_rip", "66 0f 56 05 00 01 00 00", True),
            ("xorps_rip", "0f 57 05 00 01 00 00", True),
            ("xorpd_rip", "66 0f 57 05 00 01 00 00", True),
        ]
        for label, hex_bytes, expect_rip in pos_cases:
            with self.subTest(a7_pos=label):
                raw = bytes.fromhex(hex_bytes) + b"\xc3"
                evs = list(_walk_pe_x86_64(raw))
                stops = [ev for ev in evs if ev[0] == "decode_stop"]
                self.assertEqual(stops, [], f"{label} hit unexpected decode_stop: {evs}")
                insns = [ev for ev in evs if ev[0] == "insn"]
                self.assertEqual(len(insns), 2, f"{label} expected 2 insns (op + ret), got {insns}")
                self.assertEqual((insns[0][1], insns[0][2]), (0, len(raw) - 1))
                self.assertEqual((insns[1][1], insns[1][2], insns[1][3]), (len(raw) - 1, len(raw), "term"))
                rip_evs = [ev for ev in evs if ev[0] == "rip_disp"]
                if expect_rip:
                    self.assertEqual(len(rip_evs), 1, f"{label} expected 1 rip_disp event, got {rip_evs}")
                    _, disp_pos, disp32, imm_len = rip_evs[0]
                    self.assertEqual(disp_pos, len(raw) - 5)
                    self.assertEqual(disp32, 0x100)
                    self.assertEqual(imm_len, 0)
                else:
                    self.assertEqual(rip_evs, [], f"{label} unexpected rip_disp: {rip_evs}")

        # 2. Synthetic walker negative (fail-closed) matrix: ANDNPS/ANDNPD (0x55),
        #    F2/F3/LOCK(F0)/duplicate-66 prefixes, REX.W, reg-direct REX.X, VEX/EVEX, truncation.
        neg_cases = [
            ("andnps_reg", "0f 55 c1"),
            ("andnpd_reg", "66 0f 55 c1"),
            ("andnps_mem", "0f 55 00"),
            ("andnpd_mem", "66 0f 55 00"),
            ("andps_f2", "f2 0f 54 c1"),
            ("andps_f3", "f3 0f 54 c1"),
            ("andps_lock_f0", "f0 0f 54 c1"),
            ("andpd_dup_66", "66 66 0f 54 c1"),
            ("andpd_lock_66", "f0 66 0f 54 00"),
            ("orps_f2", "f2 0f 56 c1"),
            ("orps_f3", "f3 0f 56 c1"),
            ("orps_lock_f0", "f0 0f 56 00"),
            ("orpd_dup_66", "66 66 0f 56 c1"),
            ("xorps_f2", "f2 0f 57 c1"),
            ("xorps_f3", "f3 0f 57 c1"),
            ("xorps_lock_f0", "f0 0f 57 c1"),
            ("xorpd_dup_66", "66 66 0f 57 00"),
            ("andps_rex_w_reg", "48 0f 54 c1"),
            ("andpd_rex_w_mem", "66 48 0f 54 00"),
            ("orps_rex_w_reg", "48 0f 56 c1"),
            ("orpd_rex_w_mem", "66 48 0f 56 00"),
            ("xorps_rex_w_reg", "48 0f 57 c1"),
            ("xorpd_rex_w_mem", "66 48 0f 57 00"),
            ("andps_reg_rex_x", "42 0f 54 c1"),
            ("andpd_reg_rex_x", "66 42 0f 54 c1"),
            ("orps_reg_rex_x", "42 0f 56 c1"),
            ("orpd_reg_rex_x", "66 42 0f 56 c1"),
            ("xorps_reg_rex_x", "42 0f 57 c1"),
            ("xorpd_reg_rex_x", "66 42 0f 57 c1"),
            ("vex2_vxorps", "c5 f8 57 c1"),
            ("vex2_vandpd", "c5 f9 54 c1"),
            ("vex3_vorpd", "c4 e1 79 56 c1"),
            ("evex_vxorps", "62 f1 7c 48 57 c1"),
            ("andps_trunc_op", "0f 54"),
            ("orpd_trunc_op", "66 0f 56"),
            ("xorpd_trunc_rip", "66 0f 57 05 00 10"),
            ("andps_trunc_sib", "42 0f 54 04"),
        ]
        for label, hex_bytes in neg_cases:
            with self.subTest(a7_neg=label):
                evs = list(_walk_pe_x86_64(bytes.fromhex(hex_bytes)))
                self.assertEqual(evs, [("decode_stop", 0)], f"{label} must stop fail-closed at 0, got {evs}")

        # 3. Real Clang + lld-link Win64 PE32+ fixture emitting ANDPD/XORPD with RIP-relative .rdata masks:
        #    verify walker decode, high-level lift, MOM/native parity, and MantleOS-profile materialization.
        clang = shutil.which("clang")
        lld_link = shutil.which("lld-link")
        if clang and lld_link:
            with tempfile.TemporaryDirectory(prefix="pe-a7-clang-") as td:
                td_path = Path(td)
                src = td_path / "fabs_neg.c"
                obj = td_path / "fabs_neg.obj"
                dll = td_path / "fabs_neg.dll"
                src.write_text(
                    "int _fltused = 0;\n"
                    "__declspec(dllexport) long long fabs_neg_l1_i64(long long a, long long b, long long flip) {\n"
                    "    double da = __builtin_fabs((double)a);\n"
                    "    double res = da + (double)b;\n"
                    "    if (flip) res = -res;\n"
                    "    return (long long)res;\n"
                    "}\n",
                    encoding="utf-8",
                )
                r1 = subprocess.run(
                    [clang, "--target=x86_64-pc-windows-msvc", "-O2", "-mno-avx", "-c", str(src), "-o", str(obj)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r1.returncode, 0, r1.stderr)
                r2 = subprocess.run(
                    [lld_link, "/dll", "/noentry", f"/out:{dll}", str(obj)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r2.returncode, 0, r2.stderr)
                dll_bytes = dll.read_bytes()
                img = parse_pe32plus(dll_bytes)
                self.assertIn("fabs_neg_l1_i64", img.exports_by_name)
                text_sec = next(s for s in img.sections if s.is_executable)
                rdata_sec = next(s for s in img.sections if s.name == ".rdata")
                exp = img.exports_by_name["fabs_neg_l1_i64"]
                fn_off = exp.rva - text_sec.virtual_address
                if img.pdata_bounds and exp.rva in img.pdata_bounds:
                    p_end = img.pdata_bounds[exp.rva] - text_sec.virtual_address
                else:
                    p_end = min(len(text_sec.data), text_sec.virtual_size)
                fn_bytes = text_sec.data[fn_off:p_end]

                # Confirm Clang actually emitted ANDP{S,D} (0F 54) and XORP{S,D} (0F 57) in the real PE function
                self.assertTrue(
                    b"\x0f\x54" in fn_bytes and b"\x0f\x57" in fn_bytes,
                    f"expected real Clang Win64 fabs+neg to emit 0F 54 and 0F 57, got {fn_bytes.hex()}",
                )
                evs = list(_walk_pe_x86_64(fn_bytes))
                stops = [ev for ev in evs if ev[0] == "decode_stop"]
                self.assertEqual(stops, [], f"real Win64 fabs_neg_l1_i64 hit decode_stop: {evs}")
                rip_evs = [ev for ev in evs if ev[0] == "rip_disp"]
                self.assertGreaterEqual(
                    len(rip_evs), 2, f"expected >=2 RIP-relative .rdata mask loads in fabs_neg_l1_i64, got {rip_evs}"
                )
                # Confirm PE RIP-reloc synthesizer resolves the .rdata mask targets
                r_map: Dict[int, object] = {}
                d_syms: Dict[int, int] = {}
                rd_lo = rdata_sec.virtual_address
                rd_hi = rd_lo + max(rdata_sec.virtual_size, rdata_sec.raw_size)
                _synthesize_pe_rip_relocs(
                    code=fn_bytes,
                    text_rva=text_sec.virtual_address,
                    fn_off=fn_off,
                    map_rva_to_data_addr=lambda rva: 0x04100000 + (rva - rd_lo) if rd_lo <= rva < rd_hi else None,
                    relocs_by_sec_off=r_map,
                    data_sym_addrs=d_syms,
                    next_sym_id=1,
                )
                self.assertGreaterEqual(len(r_map), 2, f"expected >=2 resolved PE .rdata RIP relocs, got {r_map}")
                crate = lift_pe32plus_to_mom(dll_bytes, module_name="fabs_neg_a7")
                from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

                parity_cases = [
                    ((10, 2, 1), -12),
                    ((-7, 3, 0), 10),
                    ((-9, -2, 1), -7),
                ]
                with tempfile.TemporaryDirectory(prefix="pe-a7-native-") as native_td:
                    native_dir = Path(native_td)
                    for idx, (args, expected) in enumerate(parity_cases):
                        with self.subTest(a7_pe_parity=args):
                            interpreted = run_lifted_pe_function(crate, "fabs_neg_l1_i64", list(args))
                            self.assertEqual(interpreted, expected)
                            elf_linux = materialize_dropin_binary(
                                dll_bytes, entry="fabs_neg_l1_i64", args=list(args),
                                module_name=f"fabs_neg_a7_{idx}",
                            )
                            exe = native_dir / f"fabs_neg_a7_{idx}"
                            exe.write_bytes(elf_linux)
                            exe.chmod(0o755)
                            proc = subprocess.run([str(exe)], capture_output=True, timeout=10)
                            self.assertEqual(proc.returncode, 0, proc.stderr)
                            self.assertEqual(struct.unpack("<q", proc.stdout)[0], expected)

                            elf_mantleos = materialize_dropin_binary(
                                dll_bytes, entry="fabs_neg_l1_i64", args=list(args),
                                module_name=f"mos_fabs_neg_a7_{idx}", os_profile="mantleos",
                            )
                            self.assertTrue(elf_mantleos.startswith(b"\x7fELF"))
                            self.assertEqual(struct.unpack_from("<H", elf_mantleos, 18)[0], 62)

        # 4. High-level synthetic PE lift accepts the supported reg-direct/memory matrix;
        #    unsupported ANDNPS/ANDNPD remain fail-closed.
        from ubeloer_primitives.self_compiler.mom.microop import MicroopKind

        high_level_good_a7 = [
            ("lift_andps_reg", "0f 54 c1 c3", MicroopKind.AND_R, False),
            ("lift_andpd_reg", "66 0f 54 c1 c3", MicroopKind.AND_R, False),
            ("lift_andpd_mem", "66 0f 54 00 c3", MicroopKind.AND_R, True),
            ("lift_orps_reg", "0f 56 c1 c3", MicroopKind.OR_R, False),
            ("lift_orpd_reg", "66 0f 56 c1 c3", MicroopKind.OR_R, False),
            ("lift_orpd_mem", "66 0f 56 00 c3", MicroopKind.OR_R, True),
            ("lift_xorps_non_self", "0f 57 c1 c3", MicroopKind.XOR_R, False),
            ("lift_xorpd_non_self", "66 0f 57 c1 c3", MicroopKind.XOR_R, False),
            ("lift_xorpd_mem", "66 0f 57 00 c3", MicroopKind.XOR_R, True),
        ]
        for label, hex_bytes, expected_kind, reads_memory in high_level_good_a7:
            with self.subTest(lift_good_a7=label):
                pe_good = build_minimal_pe32plus(bytes.fromhex(hex_bytes), exports={label: 0})
                crate_good = lift_pe32plus_to_mom(pe_good, module_name=label)
                fn = next(
                    fn for mod in crate_good.modules for fn in mod.functions if fn.name == label
                )
                kinds = [m.kind for m in fn.microops]
                self.assertIn(expected_kind, kinds, f"{label} did not lower to {expected_kind.name}: {kinds}")
                if reads_memory:
                    self.assertIn(MicroopKind.LOAD_R, kinds, f"{label} did not lower its memory source: {kinds}")

        high_level_bad_a7 = [
            ("lift_andnps_reg", "0f 55 c1 c3"),
            ("lift_andnpd_reg", "66 0f 55 c1 c3"),
        ]
        for label, hex_bytes in high_level_bad_a7:
            with self.subTest(lift_bad_a7=label):
                pe_bad = build_minimal_pe32plus(bytes.fromhex(hex_bytes), exports={"bad_a7": 0})
                with self.assertRaises(PeLiftError, msg=f"{label} must stay fail-closed in lift_pe32plus_to_mom"):
                    lift_pe32plus_to_mom(pe_bad, module_name=label)


if __name__ == "__main__":
    unittest.main()
