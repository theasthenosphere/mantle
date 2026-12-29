#!/usr/bin/env python3
"""Tests for tools/mantle_dropin.py drop-in ELF64/PE32+ CLI."""

from __future__ import annotations

import json
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
CLI_PATH = TOOLS_DIR / "mantle_dropin.py"
for _p in (str(REPO_ROOT), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import mantle_dropin
from ubeloer_primitives.self_compiler.mom.pe_lifter import build_minimal_pe32plus
from ubeloer_primitives.self_compiler.mom.tests.test_dropin_runner import _compile_linux_elf_obj
from ubeloer_primitives.self_compiler.mom.tests.test_pe_lifter import _compile_win64_c_to_pe

_KERNEL_SRC = r"""
#include <stdint.h>

int64_t dropin_mix(int64_t a, int64_t b, int64_t c) {
    uint64_t x = (uint64_t)(a * 3 + b);
    uint64_t y = (x ^ (uint64_t)c) + (~x & 0xFFULL);
    return (int64_t)y;
}
"""


def _expected_mix(a: int, b: int, c: int) -> int:
    mask = 0xFFFFFFFFFFFFFFFF
    x = ((a * 3) + b) & mask
    y = ((x ^ (c & mask)) + ((~x) & 0xFF)) & mask
    return y


def _run_cli(*cli_args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(CLI_PATH), *cli_args],
        capture_output=True,
        text=True,
        timeout=30,
    )


class MantleDropinCliTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("gcc"), "gcc required for ELF64/PE32+ CLI tests")
    def test_elf64_and_pe32plus_inspect_materialize_and_run_verify_mom(self) -> None:
        """End-to-end CLI test on both Linux ELF64 and Windows PE32+ binaries."""
        elf_bytes = _compile_linux_elf_obj(_KERNEL_SRC, "O2")
        pe_bytes = _compile_win64_c_to_pe(_KERNEL_SRC, "O2", pic=True)

        with tempfile.TemporaryDirectory(prefix="test-mantle-dropin-") as td:
            td_path = Path(td)
            fixtures = [
                ("elf64-linux", "X86_64Linux", td_path / "kernel.o", elf_bytes),
                ("pe32plus-windows", "X86_64Windows", td_path / "kernel.dll", pe_bytes),
            ]
            for expected_fmt, expected_target, bin_path, raw in fixtures:
                bin_path.write_bytes(raw)
                with self.subTest(fmt=expected_fmt):
                    # 1. inspect --json
                    ins = _run_cli("inspect", str(bin_path), "--json")
                    self.assertEqual(ins.returncode, 0, ins.stderr)
                    ins_data = json.loads(ins.stdout)
                    self.assertEqual(ins_data["status"], "ok")
                    self.assertEqual(ins_data["format"], expected_fmt)
                    self.assertEqual(ins_data["target"], expected_target)
                    self.assertIn("dropin_mix", ins_data["functions"])
                    self.assertGreater(ins_data["function_op_counts"]["dropin_mix"], 0)
                    self.assertEqual(
                        ins_data["total_ops"],
                        sum(ins_data["function_op_counts"].values()),
                    )

                    # 2. materialize --json + execute materialized ELF directly
                    out_elf = td_path / f"out_{expected_fmt.replace('+', 'p')}.elf"
                    mat = _run_cli(
                        "materialize",
                        str(bin_path),
                        "--entry", "dropin_mix",
                        "--output", str(out_elf),
                        "--arg", "0x10",
                        "--arg", "-7",
                        "--arg", "123",
                        "--json",
                    )
                    self.assertEqual(mat.returncode, 0, mat.stderr)
                    mat_data = json.loads(mat.stdout)
                    self.assertEqual(mat_data["format"], expected_fmt)
                    self.assertEqual(mat_data["entry"], "dropin_mix")
                    self.assertTrue(out_elf.exists())
                    self.assertTrue(out_elf.stat().st_mode & stat.S_IXUSR)

                    direct = subprocess.run([str(out_elf)], capture_output=True, timeout=10)
                    self.assertEqual(direct.returncode, 0)
                    self.assertEqual(len(direct.stdout), 8)
                    expected = _expected_mix(0x10, -7, 123)
                    self.assertEqual(struct.unpack("<Q", direct.stdout)[0], expected)

                    # Existing destination without --force must fail closed
                    mat_dup = _run_cli(
                        "materialize",
                        str(bin_path),
                        "--entry", "dropin_mix",
                        "--output", str(out_elf),
                    )
                    self.assertEqual(mat_dup.returncode, mantle_dropin.EXIT_ERROR)
                    self.assertIn("--force", mat_dup.stderr)

                    # With --force it atomically replaces
                    mat_force = _run_cli(
                        "materialize",
                        str(bin_path),
                        "--entry", "dropin_mix",
                        "--output", str(out_elf),
                        "--arg", "5",
                        "--arg", "6",
                        "--arg", "7",
                        "--force",
                    )
                    self.assertEqual(mat_force.returncode, 0, mat_force.stderr)
                    direct2 = subprocess.run([str(out_elf)], capture_output=True, timeout=10)
                    self.assertEqual(struct.unpack("<Q", direct2.stdout)[0], _expected_mix(5, 6, 7))

                    # 3. run --verify-mom --json
                    run = _run_cli(
                        "run",
                        str(bin_path),
                        "--entry", "dropin_mix",
                        "--arg", "-42",
                        "--arg", "0x1234",
                        "--arg", "999",
                        "--verify-mom",
                        "--json",
                    )
                    self.assertEqual(run.returncode, 0, run.stderr)
                    run_data = json.loads(run.stdout)
                    self.assertEqual(run_data["format"], expected_fmt)
                    self.assertTrue(run_data["mom_verified"])
                    self.assertEqual(run_data["rax_u64"], _expected_mix(-42, 0x1234, 999))
                    self.assertEqual(run_data["mom_u64"], run_data["rax_u64"])

    def test_fail_closed_missing_file_bad_magic_missing_entry_syscall_and_bad_args(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-mantle-dropin-neg-") as td:
            td_path = Path(td)

            # Missing file
            r = _run_cli("inspect", str(td_path / "does_not_exist.bin"))
            self.assertEqual(r.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("not found", r.stderr)

            # Bad magic
            bad_bin = td_path / "bad.bin"
            bad_bin.write_bytes(b"\x00asm\x01\x00\x00\x00")
            r = _run_cli("inspect", str(bad_bin))
            self.assertEqual(r.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("Unsupported", r.stderr)

            # Valid minimal PE32+ (`ret`) but missing entry
            ret_pe = td_path / "ret.dll"
            ret_pe.write_bytes(build_minimal_pe32plus(bytes([0xC3]), exports={"_entry": 0}, entry_offset=0))
            r = _run_cli("run", str(ret_pe), "--entry", "missing")
            self.assertEqual(r.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("Entry function 'missing' not found", r.stderr)

            # Liftable SYSCALL rejected by native materializer
            sys_pe = td_path / "syscall.dll"
            sys_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("0f 05 c3"), exports={"_entry": 0}, entry_offset=0)
            )
            r = _run_cli("materialize", str(sys_pe), "--entry", "_entry", "--output", str(td_path / "sys.elf"))
            self.assertEqual(r.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("SYSCALL", r.stderr)
            self.assertFalse((td_path / "sys.elf").exists())

            # Invalid integer --arg
            r = _run_cli("run", str(ret_pe), "--entry", "_entry", "--arg", "not_a_number")
            self.assertEqual(r.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("invalid integer argument", r.stderr)

            # Invalid --timeout
            r = _run_cli("run", str(ret_pe), "--entry", "_entry", "--timeout", "0")
            self.assertEqual(r.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("positive finite", r.stderr)

            # Output-write error: non-existent parent directory and directory destination
            r = _run_cli(
                "materialize",
                str(ret_pe),
                "--entry", "_entry",
                "--output", str(td_path / "no_such_dir" / "out.elf"),
            )
            self.assertEqual(r.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("parent directory does not exist", r.stderr)

            r = _run_cli(
                "materialize",
                str(ret_pe),
                "--entry", "_entry",
                "--output", str(td_path),
                "--force",
            )
            self.assertEqual(r.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("is a directory", r.stderr)

    def test_run_timeout_and_parity_mismatch_distinguished_from_process_failure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="test-mantle-dropin-rt-") as td:
            td_path = Path(td)

            # 1. Timeout: minimal PE32+ infinite loop `eb fe` (jmp .)
            loop_pe = td_path / "loop.dll"
            loop_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("eb fe"), exports={"_entry": 0}, entry_offset=0)
            )
            r_to = _run_cli("run", str(loop_pe), "--entry", "_entry", "--timeout", "0.2")
            self.assertEqual(r_to.returncode, mantle_dropin.EXIT_TIMEOUT)
            self.assertIn("timed out", r_to.stderr)

            # 2. Parity mismatch returns EXIT_PARITY_FAIL (3), distinct from EXIT_PROC_FAIL (2)
            ret_pe = td_path / "ret42.dll"
            # mov eax, 42; ret
            ret_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("b8 2a 00 00 00 c3"), exports={"_entry": 0}, entry_offset=0)
            )
            with mock.patch.object(mantle_dropin, "run_dropin_binary", return_value=("pe32+", 99)):
                rc = mantle_dropin.main(["run", str(ret_pe), "--entry", "_entry", "--verify-mom"])
            self.assertEqual(rc, mantle_dropin.EXIT_PARITY_FAIL)

            # 3. Process failure (non-zero return code, e.g. div-by-zero SIGFPE) returns EXIT_PROC_FAIL (2)
            # xor eax, eax; xor edx, edx; idiv eax; ret
            div0_pe = td_path / "div0.dll"
            div0_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("31 c0 31 d2 f7 f8 c3"), exports={"_entry": 0}, entry_offset=0)
            )
            r_pf = _run_cli("run", str(div0_pe), "--entry", "_entry")
            self.assertEqual(r_pf.returncode, mantle_dropin.EXIT_PROC_FAIL)
            self.assertIn("failed with exit code", r_pf.stderr)

    def test_structured_json_errors_across_all_exit_codes(self) -> None:
        """--json emits structured JSON error payloads on stdout for exit codes 1, 2, 3, and 124."""
        import contextlib
        import io

        with tempfile.TemporaryDirectory(prefix="test-mantle-dropin-jerr-") as td:
            td_path = Path(td)

            # Exit 1: inspect bad magic --json
            bad_bin = td_path / "bad.bin"
            bad_bin.write_bytes(b"\x00asm\x01\x00\x00\x00")
            r1 = _run_cli("inspect", str(bad_bin), "--json")
            self.assertEqual(r1.returncode, mantle_dropin.EXIT_ERROR)
            self.assertEqual(r1.stderr, "")
            d1 = json.loads(r1.stdout)
            self.assertEqual(d1["status"], "error")
            self.assertEqual(d1["command"], "inspect")
            self.assertEqual(d1["exit_code"], mantle_dropin.EXIT_ERROR)
            self.assertEqual(d1["error_type"], "DropinError")
            self.assertIn("Unsupported", d1["error"])

            # Exit 1: materialize unsupported SYSCALL --json
            sys_pe = td_path / "syscall.dll"
            sys_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("0f 05 c3"), exports={"_entry": 0}, entry_offset=0)
            )
            out_sys = td_path / "sys.elf"
            r1m = _run_cli("materialize", str(sys_pe), "--entry", "_entry", "-o", str(out_sys), "--json")
            self.assertEqual(r1m.returncode, mantle_dropin.EXIT_ERROR)
            self.assertEqual(r1m.stderr, "")
            self.assertFalse(out_sys.exists())
            d1m = json.loads(r1m.stdout)
            self.assertEqual(d1m["status"], "error")
            self.assertEqual(d1m["command"], "materialize")
            self.assertEqual(d1m["exit_code"], mantle_dropin.EXIT_ERROR)
            self.assertEqual(d1m["error_type"], "MaterializeError")
            self.assertIn("SYSCALL", d1m["error"])

            # Exit 2: native process failure (SIGFPE) --json
            div0_pe = td_path / "div0.dll"
            div0_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("31 c0 31 d2 f7 f8 c3"), exports={"_entry": 0}, entry_offset=0)
            )
            r2 = _run_cli("run", str(div0_pe), "--entry", "_entry", "--json")
            self.assertEqual(r2.returncode, mantle_dropin.EXIT_PROC_FAIL)
            self.assertEqual(r2.stderr, "")
            d2 = json.loads(r2.stdout)
            self.assertEqual(d2["status"], "error")
            self.assertEqual(d2["command"], "run")
            self.assertEqual(d2["exit_code"], mantle_dropin.EXIT_PROC_FAIL)
            self.assertEqual(d2["error_type"], "ProcessError")
            self.assertEqual(d2["format"], "pe32plus-windows")
            self.assertEqual(d2["entry"], "_entry")
            self.assertNotEqual(d2["returncode"], 0)

            # Exit 3: --verify-mom parity mismatch --json
            ret_pe = td_path / "ret42.dll"
            ret_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("b8 2a 00 00 00 c3"), exports={"_entry": 0}, entry_offset=0)
            )
            buf = io.StringIO()
            with mock.patch.object(mantle_dropin, "run_dropin_binary", return_value=("pe32plus-windows", 99)):
                with contextlib.redirect_stdout(buf):
                    rc3 = mantle_dropin.main(["run", str(ret_pe), "--entry", "_entry", "--verify-mom", "--json"])
            self.assertEqual(rc3, mantle_dropin.EXIT_PARITY_FAIL)
            d3 = json.loads(buf.getvalue())
            self.assertEqual(d3["status"], "error")
            self.assertEqual(d3["command"], "run")
            self.assertEqual(d3["exit_code"], mantle_dropin.EXIT_PARITY_FAIL)
            self.assertEqual(d3["error_type"], "ParityMismatchError")
            self.assertEqual(d3["native_u64"], 42)
            self.assertEqual(d3["mom_u64"], 99)

            # Exit 124: timeout --json
            loop_pe = td_path / "loop.dll"
            loop_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("eb fe"), exports={"_entry": 0}, entry_offset=0)
            )
            r124 = _run_cli("run", str(loop_pe), "--entry", "_entry", "--timeout", "0.2", "--json")
            self.assertEqual(r124.returncode, mantle_dropin.EXIT_TIMEOUT)
            self.assertEqual(r124.stderr, "")
            d124 = json.loads(r124.stdout)
            self.assertEqual(d124["status"], "error")
            self.assertEqual(d124["command"], "run")
            self.assertEqual(d124["exit_code"], mantle_dropin.EXIT_TIMEOUT)
            self.assertEqual(d124["error_type"], "TimeoutError")
            self.assertEqual(d124["timeout_seconds"], 0.2)


if __name__ == "__main__":
    unittest.main()
