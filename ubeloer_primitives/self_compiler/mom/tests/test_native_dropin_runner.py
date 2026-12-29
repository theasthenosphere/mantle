#!/usr/bin/env python3
"""End-to-end tests for native ELF/PE drop-in materialization to ELF64 bytes."""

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
    DropinError,
    lift_dropin_binary,
    run_dropin_binary,
)
from ubeloer_primitives.self_compiler.mom.native_dropin import (
    materialize_dropin_binary,
)
from ubeloer_primitives.self_compiler.mom.native_materialize import MaterializeError
from ubeloer_primitives.self_compiler.mom.pe_lifter import build_minimal_pe32plus
from ubeloer_primitives.self_compiler.mom.tests.test_dropin_runner import (
    _compile_linux_elf_obj,
)
from ubeloer_primitives.self_compiler.mom.tests.test_pe_lifter import (
    _compile_win64_c_to_pe,
)

_MASK64 = (1 << 64) - 1

_ARITH_SOURCE = """
#include <stdint.h>

int64_t dropin_arith6(
    int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, int64_t f
) {
    return ((a * 3) + (b * -5)) ^ ((c + 17) - (d * 7)) + (e * 11) + (f * 13);
}
"""


def _expected_arith6(args: list[int]) -> int:
    a, b, c, d, e, f = args
    return (((a * 3) + (b * -5)) ^ ((c + 17) - (d * 7)) + (e * 11) + (f * 13)) & _MASK64


def _assert_and_run_materialized_elf(test: unittest.TestCase, elf_bytes: bytes) -> int:
    """Validate the returned bytes as Linux ELF64, execute natively, return RAX."""
    test.assertIsInstance(elf_bytes, bytes)
    test.assertEqual(elf_bytes[:4], b"\x7fELF")
    e_type, e_machine = struct.unpack_from("<HH", elf_bytes, 16)
    test.assertEqual(e_type, 2)       # ET_EXEC
    test.assertEqual(e_machine, 62)   # EM_X86_64
    with tempfile.TemporaryDirectory(prefix="mom-native-dropin-") as td:
        bin_path = Path(td) / "materialized_dropin"
        bin_path.write_bytes(elf_bytes)
        bin_path.chmod(0o755)
        validate_linux_elf(bin_path)
        proc = subprocess.run([str(bin_path)], capture_output=True, timeout=10)
        test.assertEqual(
            proc.returncode,
            0,
            f"native drop-in execution failed rc={proc.returncode} stderr={proc.stderr!r}",
        )
        test.assertEqual(len(proc.stdout), 8, "expected 8-byte RAX result on stdout")
        return struct.unpack("<Q", proc.stdout)[0]


class NativeDropinRunnerTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("gcc"), "gcc required for ELF64 drop-in fixture")
    def test_elf64_dropin_materializes_natively_and_matches_mom_interpreter(self) -> None:
        """Compiled Linux ELF64 -> materialized ELF64 executes natively and matches MOM."""
        cases = (
            [1, 2, 3, 4, 5, 6],
            [-7, 11, -3, 5, 13, -17],
            [0x1234, -0x5678, 99, -100, 1 << 20, -(1 << 25)],
        )
        for opt in ("O0", "O2"):
            with self.subTest(opt=opt):
                elf_in = _compile_linux_elf_obj(_ARITH_SOURCE, opt)
                for args in cases:
                    elf_native = materialize_dropin_binary(
                        elf_in, "dropin_arith6", args, module_name=f"elf_dropin_{opt}"
                    )
                    native_rax = _assert_and_run_materialized_elf(self, elf_native)
                    _, oracle_rax = run_dropin_binary(
                        elf_in, "dropin_arith6", args, module_name=f"elf_mom_{opt}"
                    )
                    self.assertEqual(native_rax, oracle_rax & _MASK64)
                    self.assertEqual(native_rax, _expected_arith6(args))

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for PE32+ drop-in fixture")
    def test_pe32plus_dropin_materializes_natively_and_matches_mom_interpreter(self) -> None:
        """Compiled Windows PE32+ -> materialized ELF64 (Win64 harness) matches MOM."""
        cases = (
            [2, 3, 4, 5, 6, 7],
            [-5, 8, -2, 11, 100, -40],
            [0xABC, -0xDEF, 42, -99, -(1 << 24), 1 << 19],
        )
        for opt in ("O0", "O2"):
            with self.subTest(opt=opt):
                pe_in = _compile_win64_c_to_pe(_ARITH_SOURCE, opt, pic=True)
                for args in cases:
                    elf_native = materialize_dropin_binary(
                        pe_in, "dropin_arith6", args, module_name=f"pe_dropin_{opt}"
                    )
                    native_rax = _assert_and_run_materialized_elf(self, elf_native)
                    _, oracle_rax = run_dropin_binary(
                        pe_in, "dropin_arith6", args, module_name=f"pe_mom_{opt}"
                    )
                    self.assertEqual(native_rax, oracle_rax & _MASK64)
                    self.assertEqual(native_rax, _expected_arith6(args))

    def test_dropin_materializer_fail_closed_unsupported_formats_and_inputs(self) -> None:
        for bad in (b"", b"\xcf\xfa\xed\xfe", b"\x00asm\x01\x00\x00\x00", b"#!/bin/sh\n"):
            with self.assertRaisesRegex(DropinError, "Unsupported dropped-in binary format"):
                materialize_dropin_binary(bad, "_entry")
        with self.assertRaisesRegex(DropinError, "ELF64 lift failed"):
            materialize_dropin_binary(b"\x7fELF", "_entry")
        with self.assertRaisesRegex(DropinError, "PE32\\+ lift failed"):
            materialize_dropin_binary(b"MZ", "_entry")
        with self.assertRaisesRegex(DropinError, "must be bytes"):
            materialize_dropin_binary("not-bytes", "_entry")  # type: ignore[arg-type]

    def test_dropin_materializer_fail_closed_missing_entry_and_unsupported_microop(self) -> None:
        # Minimal valid PE32+: `ret` lifts cleanly, but requested entry is absent.
        ret_pe = build_minimal_pe32plus(bytes([0xC3]), exports={"_entry": 0}, entry_offset=0)
        with self.assertRaisesRegex(MaterializeError, "Entry function 'missing' not found"):
            materialize_dropin_binary(ret_pe, "missing")

        # Liftable LOCK XADD instruction is not supported by the native materializer.
        atomic_pe = build_minimal_pe32plus(
            bytes.fromhex("f0 48 0f c1 37 c3"),  # lock xadd %rsi, (%rdi); ret
            exports={"_entry": 0},
            entry_offset=0,
        )
        fmt, crate = lift_dropin_binary(atomic_pe)
        self.assertIsNotNone(fmt)
        self.assertTrue(crate.modules[0].functions)
        with self.assertRaisesRegex(MaterializeError, "unsupported MicroopKind ATOMIC_FADD"):
            materialize_dropin_binary(atomic_pe, "_entry")


if __name__ == "__main__":
    unittest.main()
