#!/usr/bin/env python3
"""Cross-format drop-in binary tests (Linux ELF64 vs Windows PE32+) + PE32+ DIR64 .reloc tests."""

from __future__ import annotations

import shutil
import struct
import subprocess
import tempfile
from pathlib import Path
import unittest

from ubeloer_primitives.self_compiler.mom.dropin_runner import (
    BinaryFormat,
    DropinError,
    detect_binary_format,
    lift_dropin_binary,
    run_dropin_binary,
    run_dropin_file,
)
from ubeloer_primitives.self_compiler.mom.microop import Target
from ubeloer_primitives.self_compiler.mom.pe_lifter import (
    PeLiftError,
    build_minimal_pe32plus,
    lift_pe32plus_to_mom,
    run_lifted_pe_function,
)
from ubeloer_primitives.self_compiler.mom.tests.test_pe_lifter import _compile_win64_c_to_pe


def _compile_linux_elf_obj(c_source: str, opt_level: str) -> bytes:
    """Compile C to a Linux x86-64 ELF64 relocatable object with System V ABI."""
    with tempfile.TemporaryDirectory(prefix="dropin-elf-test-") as td:
        tdp = Path(td)
        src = tdp / "mod.c"
        obj = tdp / "mod.o"
        src.write_text(c_source, encoding="utf-8")
        subprocess.run(
            [
                "gcc",
                f"-{opt_level}",
                "-fno-asynchronous-unwind-tables",
                "-fno-stack-protector",
                "-fPIC",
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
        return obj.read_bytes()


class DropinRunnerTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("gcc"), "gcc required for cross-format ELF64 vs PE32+ parity")
    def test_cross_format_linux_elf_and_windows_pe_bit_identical_northstar_workloads(self) -> None:
        """Compile the EXACT SAME Inference + Blockchain C kernel to both Linux ELF64
        (System V ABI) and Windows PE32+ (Microsoft Win64 ABI), drop both into
        run_dropin_binary(), and verify bit-identical MOM execution across -O0/-O1/-O2."""
        c_code = """
        #include <stdint.h>

        static const int64_t WEIGHTS[4] = { 5, -3, 9, 13 };
        static const uint64_t ROUND_K[4] = {
            0x428A2F98ULL, 0x71374491ULL, 0xB5C0FBCFULL, 0xE9B5DBA5ULL
        };
        static int64_t g_chain_nonce = 17;

        int64_t inference_dot4(int64_t a, int64_t b, int64_t c, int64_t d) {
            return a * WEIGHTS[0] + b * WEIGHTS[1] + c * WEIGHTS[2] + d * WEIGHTS[3];
        }

        int64_t chain_mix_step(int64_t state, int64_t msg, int64_t r) {
            uint64_t k = ROUND_K[r & 3];
            uint64_t x = ((uint64_t)state ^ k) + (uint64_t)msg;
            g_chain_nonce += (r + 1);
            return (int64_t)((x & 0xFFFFFFULL) + (uint64_t)g_chain_nonce);
        }
        """
        for opt in ("O0", "O1", "O2"):
            with self.subTest(opt=opt):
                elf_bytes = _compile_linux_elf_obj(c_code, opt)
                pe_bytes = _compile_win64_c_to_pe(c_code, opt, pic=True)

                fmt_elf, crate_elf = lift_dropin_binary(elf_bytes, module_name=f"elf_{opt}")
                fmt_pe, crate_pe = lift_dropin_binary(pe_bytes, module_name=f"pe_{opt}")
                self.assertEqual(fmt_elf, BinaryFormat.ELF64_LINUX)
                self.assertEqual(fmt_pe, BinaryFormat.PE32PLUS_WINDOWS)
                self.assertEqual(crate_elf.target, Target.X86_64Linux)
                self.assertEqual(crate_pe.target, Target.X86_64Windows)

                for args in ([2, 4, 6, 8], [-7, 11, -3, 5], [0, 0, 0, 1]):
                    _, r_elf = run_dropin_binary(elf_bytes, "inference_dot4", args)
                    _, r_pe = run_dropin_binary(pe_bytes, "inference_dot4", args)
                    want = args[0] * 5 + args[1] * (-3) + args[2] * 9 + args[3] * 13
                    self.assertEqual(r_elf, want)
                    self.assertEqual(r_pe, want)
                    self.assertEqual(r_elf, r_pe)

                for args in ([0x1234, 0x5678, 0], [0xABCDEF, 99, 2], [42, -13, 3]):
                    _, r_elf = run_dropin_binary(elf_bytes, "chain_mix_step", args)
                    _, r_pe = run_dropin_binary(pe_bytes, "chain_mix_step", args)
                    self.assertEqual(r_elf, r_pe)

    def test_pe32plus_dir64_data_pointer_table_relocation(self) -> None:
        """Verify PE32+ .reloc IMAGE_REL_BASED_DIR64 patches pointer tables in .rdata/.data
        into GLOBAL_DATA_BASE space for both preferred (0x140000000) and rebased
        (0x7FF600000000) ImageBase values."""
        disp = struct.pack("<i", 0x2000 - 0x1007)
        code = bytes([0x48, 0x8B, 0x05]) + disp + bytes([0x48, 0x8B, 0x00, 0xC3])
        for image_base in (0x140000000, 0x7FF600000000):
            with self.subTest(image_base=hex(image_base)):
                rdata = struct.pack("<QQq", image_base + 0x2010, 0, 0x1122334455667788)
                pe_bytes = build_minimal_pe32plus(
                    code,
                    exports={},
                    entry_offset=0,
                    rdata_bytes=rdata,
                    reloc_dir64_rvas=[0x2000],
                    image_base=image_base,
                )
                crate = lift_pe32plus_to_mom(pe_bytes, module_name="pe_dir64")
                self.assertEqual(crate.target, Target.X86_64Windows)
                self.assertEqual(run_lifted_pe_function(crate, "_entry", []), 0x1122334455667788)

                with tempfile.TemporaryDirectory(prefix="dropin-file-") as td:
                    p = Path(td) / "ptr_table.exe"
                    p.write_bytes(pe_bytes)
                    fmt, res = run_dropin_file(p, "_entry", [])
                    self.assertEqual(fmt, BinaryFormat.PE32PLUS_WINDOWS)
                    self.assertEqual(res, 0x1122334455667788)

    def test_pe32plus_dir64_reloc_rejects_code_slot_unmapped_target_and_unsupported_type(self) -> None:
        image_base = 0x140000000
        code = bytes([0x48, 0x89, 0xC8, 0xC3])
        # DIR64 slot pointing into .text (RVA 0x1000) must fail closed
        pe_code_reloc = build_minimal_pe32plus(
            code, exports={}, entry_offset=0, rdata_bytes=b"\x00" * 16,
            reloc_dir64_rvas=[0x1000], image_base=image_base,
        )
        with self.assertRaisesRegex(PeLiftError, "outside mapped data sections"):
            lift_pe32plus_to_mom(pe_code_reloc)

        # DIR64 slot in .rdata whose value points outside mapped data sections must fail closed
        bad_rdata = struct.pack("<QQ", image_base + 0x9000, 0)
        pe_bad_target = build_minimal_pe32plus(
            code, exports={}, entry_offset=0, rdata_bytes=bad_rdata,
            reloc_dir64_rvas=[0x2000], image_base=image_base,
        )
        with self.assertRaisesRegex(PeLiftError, "target RVA"):
            lift_pe32plus_to_mom(pe_bad_target)

        # Unsupported relocation type (HIGHLOW=3) must fail closed at parse time
        pe_valid = bytearray(build_minimal_pe32plus(
            code, exports={}, entry_offset=0, rdata_bytes=struct.pack("<QQ", image_base + 0x2008, 0),
            reloc_dir64_rvas=[0x2000], image_base=image_base,
        ))
        (e_lfanew,) = struct.unpack_from("<I", pe_valid, 0x3C)
        # Patch first reloc entry in .reloc section (last 0x200-aligned section) from type 10 to type 3
        reloc_off = len(pe_valid) - 0x200
        struct.pack_into("<H", pe_valid, reloc_off + 8, (3 << 12) | 0x000)
        with self.assertRaisesRegex(PeLiftError, "Unsupported PE32\\+ base relocations entry type 3"):
            lift_pe32plus_to_mom(bytes(pe_valid))

    def test_dropin_runner_fail_closed_unknown_formats_and_missing_file(self) -> None:
        for bad in (b"", b"\xcf\xfa\xed\xfe", b"\x00asm\x01\x00\x00\x00", b"#!/bin/sh\n"):
            with self.assertRaisesRegex(DropinError, "Unsupported dropped-in binary format"):
                detect_binary_format(bad)
        with self.assertRaisesRegex(DropinError, "not found"):
            run_dropin_file("/nonexistent/dropin_binary.bin", "_entry")


if __name__ == "__main__":
    unittest.main()
