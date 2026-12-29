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

    @unittest.skipUnless(shutil.which("gcc"), "gcc required for ELF64/PE32+ CLI verify tests")
    def test_verify_batch_elf64_and_pe32plus_oracle_and_mom_parity(self) -> None:
        """Batch verify subcommand runs multi-case oracle + --verify-mom parity on both ELF64 and PE32+."""
        elf_bytes = _compile_linux_elf_obj(_KERNEL_SRC, "O2")
        pe_bytes = _compile_win64_c_to_pe(_KERNEL_SRC, "O2", pic=True)

        vectors = [
            (0x10, -7, 123),
            (0, 0, 0),
            (-42, 1000, -999),
        ]
        cases_with_exp = [
            {"entry": "dropin_mix", "args": [a, b, c], "expected": _expected_mix(a, b, c)}
            for a, b, c in vectors
        ]
        cases_mom_only = [{"entry": "dropin_mix", "args": [a, b, c]} for a, b, c in vectors]

        with tempfile.TemporaryDirectory(prefix="test-mantle-dropin-ver-") as td:
            td_path = Path(td)
            cases_exp_p = td_path / "cases_exp.json"
            cases_exp_p.write_text(json.dumps(cases_with_exp), encoding="utf-8")
            cases_mom_p = td_path / "cases_mom.json"
            cases_mom_p.write_text(json.dumps(cases_mom_only), encoding="utf-8")

            for expected_fmt, fname, raw in [
                ("elf64-linux", "kernel.o", elf_bytes),
                ("pe32plus-windows", "kernel.dll", pe_bytes),
            ]:
                bin_p = td_path / fname
                bin_p.write_bytes(raw)
                with self.subTest(fmt=expected_fmt):
                    r = _run_cli("verify", str(bin_p), "--cases", str(cases_exp_p), "--verify-mom", "--json")
                    self.assertEqual(r.returncode, 0, r.stderr or r.stdout)
                    d = json.loads(r.stdout)
                    self.assertEqual(d["status"], "ok")
                    self.assertEqual(d["command"], "verify")
                    self.assertEqual(d["format"], expected_fmt)
                    self.assertEqual(d["total_cases"], 3)
                    self.assertEqual(d["passed_cases"], 3)
                    self.assertTrue(d["mom_verified"])
                    for idx, (a, b, c) in enumerate(vectors):
                        self.assertEqual(d["cases"][idx]["case_index"], idx)
                        self.assertEqual(d["cases"][idx]["rax_u64"], _expected_mix(a, b, c))
                        self.assertEqual(d["cases"][idx]["mom_u64"], _expected_mix(a, b, c))

                    # Omitting expected succeeds when --verify-mom supplies the oracle
                    r_mom = _run_cli("verify", str(bin_p), "--cases", str(cases_mom_p), "--verify-mom", "--json")
                    self.assertEqual(r_mom.returncode, 0, r_mom.stderr or r_mom.stdout)
                    d_mom = json.loads(r_mom.stdout)
                    self.assertEqual(d_mom["passed_cases"], 3)

    def test_verify_batch_fail_closed_schema_oracle_mismatch_and_timeout(self) -> None:
        """Batch verify rejects malformed/no-oracle/bool/out-of-range cases (exit 1) and
        reports stable case_index on oracle mismatch (exit 3), MOM mismatch (exit 3), and timeout (exit 124)."""
        import contextlib
        import io

        with tempfile.TemporaryDirectory(prefix="test-mantle-dropin-verneg-") as td:
            td_path = Path(td)
            # mov eax, 42; ret
            ret_pe = td_path / "ret42.dll"
            ret_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("b8 2a 00 00 00 c3"), exports={"_entry": 0}, entry_offset=0)
            )

            # 1. Fail-closed schema / oracle / bool / range cases (all exit 1)
            bad_cases = [
                ("malformed_json", "{not json"),
                ("empty_list", json.dumps([])),
                ("unknown_key", json.dumps([{"entry": "_entry", "expected": 42, "extra": 1}])),
                ("bool_arg", json.dumps([{"entry": "_entry", "args": [True], "expected": 42}])),
                ("bool_expected", json.dumps([{"entry": "_entry", "expected": False}])),
                ("arg_overflow", json.dumps([{"entry": "_entry", "args": [1 << 64], "expected": 42}])),
                ("expected_underflow", json.dumps([{"entry": "_entry", "expected": -(1 << 63) - 1}])),
                ("no_oracle_source", json.dumps([{"entry": "_entry", "args": []}])),
            ]
            for label, payload in bad_cases:
                with self.subTest(bad_case=label):
                    cp = td_path / f"{label}.json"
                    cp.write_text(payload, encoding="utf-8")
                    r = _run_cli("verify", str(ret_pe), "--cases", str(cp), "--json")
                    self.assertEqual(r.returncode, mantle_dropin.EXIT_ERROR)
                    self.assertEqual(r.stderr, "")
                    d = json.loads(r.stdout)
                    self.assertEqual(d["status"], "error")
                    self.assertEqual(d["command"], "verify")
                    self.assertEqual(d["exit_code"], mantle_dropin.EXIT_ERROR)
                    self.assertEqual(d["error_type"], "ValueError")

            # 2. Oracle mismatch at case_index == 1 (case 0 passes, case 1 fails)
            mm_p = td_path / "mismatch.json"
            mm_p.write_text(
                json.dumps([
                    {"entry": "_entry", "expected": 42},
                    {"entry": "_entry", "expected": 99},
                ]),
                encoding="utf-8",
            )
            r_mm = _run_cli("verify", str(ret_pe), "--cases", str(mm_p), "--json")
            self.assertEqual(r_mm.returncode, mantle_dropin.EXIT_PARITY_FAIL)
            self.assertEqual(r_mm.stderr, "")
            d_mm = json.loads(r_mm.stdout)
            self.assertEqual(d_mm["error_type"], "OracleMismatchError")
            self.assertEqual(d_mm["case_index"], 1)
            self.assertEqual(d_mm["native_u64"], 42)
            self.assertEqual(d_mm["expected_u64"], 99)

            # 3. --verify-mom mismatch at case_index == 0
            mom_p = td_path / "mom_mm.json"
            mom_p.write_text(json.dumps([{"entry": "_entry", "expected": 42}]), encoding="utf-8")
            buf = io.StringIO()
            with mock.patch.object(mantle_dropin, "run_dropin_binary", return_value=("pe32plus-windows", 99)):
                with contextlib.redirect_stdout(buf):
                    rc_mom = mantle_dropin.main(
                        ["verify", str(ret_pe), "--cases", str(mom_p), "--verify-mom", "--json"]
                    )
            self.assertEqual(rc_mom, mantle_dropin.EXIT_PARITY_FAIL)
            d_mom = json.loads(buf.getvalue())
            self.assertEqual(d_mom["error_type"], "ParityMismatchError")
            self.assertEqual(d_mom["case_index"], 0)
            self.assertEqual(d_mom["native_u64"], 42)
            self.assertEqual(d_mom["mom_u64"], 99)

            # 4. Timeout at case_index == 0
            loop_pe = td_path / "loop.dll"
            loop_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("eb fe"), exports={"_entry": 0}, entry_offset=0)
            )
            to_p = td_path / "timeout.json"
            to_p.write_text(json.dumps([{"entry": "_entry", "expected": 0}]), encoding="utf-8")
            r_to = _run_cli("verify", str(loop_pe), "--cases", str(to_p), "--timeout", "0.2", "--json")
            self.assertEqual(r_to.returncode, mantle_dropin.EXIT_TIMEOUT)
            self.assertEqual(r_to.stderr, "")
            d_to = json.loads(r_to.stdout)
            self.assertEqual(d_to["error_type"], "TimeoutError")
            self.assertEqual(d_to["case_index"], 0)
            self.assertEqual(d_to["timeout_seconds"], 0.2)

    def test_verify_manifest_adversarial_types_paths_duplicates_and_midbatch_errors(self) -> None:
        """Adversarial verify manifest audit: wrong JSON types, duplicate keys, NaN/Infinity,
        entry hygiene, arg/case bounds, non-regular/FIFO/dangling/oversized/bad-UTF8 paths,
        symlink output guard, and mid-batch case_index error reporting."""
        import contextlib
        import io
        import os

        with tempfile.TemporaryDirectory(prefix="test-mantle-dropin-adv-") as td:
            td_path = Path(td)
            ret_pe = td_path / "ret42.dll"
            ret_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("b8 2a 00 00 00 c3"), exports={"_entry": 0}, entry_offset=0)
            )

            # 1. Adversarial JSON payloads (all must fail closed with EXIT_ERROR + ValueError)
            adv_json_cases = [
                ("top_obj", "{}"),
                ("top_int", "42"),
                ("top_str", '"hello"'),
                ("top_bool", "true"),
                ("top_null", "null"),
                ("item_int", "[123]"),
                ("item_str", '["x"]'),
                ("item_null", "[null]"),
                ("item_list", "[[]]"),
                ("item_bool", "[true]"),
                ("dup_entry_key", '[{"entry": "_entry", "entry": "_entry", "expected": 42}]'),
                ("dup_expected_key", '[{"entry": "_entry", "expected": 99, "expected": 42}]'),
                ("nan_constant", '[{"entry": "_entry", "expected": NaN}]'),
                ("inf_constant", '[{"entry": "_entry", "args": [Infinity], "expected": 42}]'),
                ("missing_entry", json.dumps([{"expected": 42}])),
                ("non_str_entry", json.dumps([{"entry": 123, "expected": 42}])),
                ("empty_entry", json.dumps([{"entry": "", "expected": 42}])),
                ("padded_entry", json.dumps([{"entry": " _entry ", "expected": 42}])),
                ("ctrl_char_entry", json.dumps([{"entry": "_entry\n", "expected": 42}])),
                ("args_null", json.dumps([{"entry": "_entry", "args": None, "expected": 42}])),
                ("args_str", json.dumps([{"entry": "_entry", "args": "123", "expected": 42}])),
                ("args_dict", json.dumps([{"entry": "_entry", "args": {}, "expected": 42}])),
                ("args_float", json.dumps([{"entry": "_entry", "args": [1.5], "expected": 42}])),
                ("args_elem_str", json.dumps([{"entry": "_entry", "args": ["1"], "expected": 42}])),
                ("args_elem_null", json.dumps([{"entry": "_entry", "args": [None], "expected": 42}])),
                ("args_too_many", json.dumps([{"entry": "_entry", "args": [0] * 65, "expected": 42}])),
                ("expected_null", json.dumps([{"entry": "_entry", "expected": None}])),
                ("expected_float", json.dumps([{"entry": "_entry", "expected": 42.0}])),
                ("expected_str", json.dumps([{"entry": "_entry", "expected": "42"}])),
                ("expected_list", json.dumps([{"entry": "_entry", "expected": [42]}])),
            ]
            for label, raw_text in adv_json_cases:
                with self.subTest(adv_json=label):
                    cp = td_path / f"{label}.json"
                    cp.write_text(raw_text, encoding="utf-8")
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = mantle_dropin.main(["verify", str(ret_pe), "--cases", str(cp), "--json"])
                    self.assertEqual(rc, mantle_dropin.EXIT_ERROR)
                    d = json.loads(buf.getvalue())
                    self.assertEqual(d["status"], "error")
                    self.assertEqual(d["error_type"], "ValueError")

            # 2. Invalid UTF-8 bytes in --cases
            bad_utf8 = td_path / "bad_utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe\x00\x01")
            r_u8 = _run_cli("verify", str(ret_pe), "--cases", str(bad_utf8), "--json")
            self.assertEqual(r_u8.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("UTF-8", json.loads(r_u8.stdout)["error"])

            # 3. Excessive case count fails closed before running any case
            many_p = td_path / "many.json"
            many_p.write_text(json.dumps([{"entry": "_entry", "expected": 42}] * 5), encoding="utf-8")
            buf = io.StringIO()
            with mock.patch.object(mantle_dropin, "_MAX_VERIFY_CASES", 4):
                with contextlib.redirect_stdout(buf):
                    rc_many = mantle_dropin.main(["verify", str(ret_pe), "--cases", str(many_p), "--json"])
            self.assertEqual(rc_many, mantle_dropin.EXIT_ERROR)
            self.assertIn("too many cases", json.loads(buf.getvalue())["error"])

            # 4. Oversized cases file fails closed
            buf = io.StringIO()
            with mock.patch.object(mantle_dropin, "_MAX_CASES_BYTES", 16):
                with contextlib.redirect_stdout(buf):
                    rc_big = mantle_dropin.main(["verify", str(ret_pe), "--cases", str(many_p), "--json"])
            self.assertEqual(rc_big, mantle_dropin.EXIT_ERROR)
            self.assertIn("exceeds maximum size", json.loads(buf.getvalue())["error"])

            # 5. Unsafe paths: FIFO (must fail closed immediately without hanging), dangling symlink, directory
            fifo_p = td_path / "pipe.fifo"
            os.mkfifo(fifo_p)
            r_fifo_cases = _run_cli("verify", str(ret_pe), "--cases", str(fifo_p), "--json")
            self.assertEqual(r_fifo_cases.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("regular file", json.loads(r_fifo_cases.stdout)["error"])

            valid_p = td_path / "valid.json"
            valid_p.write_text(json.dumps([{"entry": "_entry", "expected": 42}]), encoding="utf-8")
            r_fifo_bin = _run_cli("verify", str(fifo_p), "--cases", str(valid_p), "--json")
            self.assertEqual(r_fifo_bin.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("regular file", json.loads(r_fifo_bin.stdout)["error"])

            dangling = td_path / "dangling.json"
            dangling.symlink_to(td_path / "does_not_exist.json")
            r_dang = _run_cli("verify", str(ret_pe), "--cases", str(dangling), "--json")
            self.assertEqual(r_dang.returncode, mantle_dropin.EXIT_ERROR)
            self.assertEqual(json.loads(r_dang.stdout)["error_type"], "FileNotFoundError")

            r_dir = _run_cli("verify", str(ret_pe), "--cases", str(td_path), "--json")
            self.assertEqual(r_dir.returncode, mantle_dropin.EXIT_ERROR)
            self.assertEqual(json.loads(r_dir.stdout)["error_type"], "IsADirectoryError")

            # 6. Materialize refuses symlink destination even with --force and preserves target
            target_file = td_path / "victim.bin"
            target_file.write_bytes(b"original-bytes")
            sym_out = td_path / "out_link"
            sym_out.symlink_to(target_file)
            r_sym = _run_cli("materialize", str(ret_pe), "--entry", "_entry", "-o", str(sym_out), "--force", "--json")
            self.assertEqual(r_sym.returncode, mantle_dropin.EXIT_ERROR)
            self.assertIn("symlink", json.loads(r_sym.stdout)["error"])
            self.assertEqual(target_file.read_bytes(), b"original-bytes")

            # 7. Mid-batch missing entry reports case_index == 1 and entry name in JSON
            mid_p = td_path / "midbatch.json"
            mid_p.write_text(
                json.dumps([
                    {"entry": "_entry", "expected": 42},
                    {"entry": "nonexistent_fn", "expected": 0},
                ]),
                encoding="utf-8",
            )
            r_mid = _run_cli("verify", str(ret_pe), "--cases", str(mid_p), "--json")
            self.assertEqual(r_mid.returncode, mantle_dropin.EXIT_ERROR)
            self.assertEqual(r_mid.stderr, "")
            d_mid = json.loads(r_mid.stdout)
            self.assertEqual(d_mid["error_type"], "MaterializeError")
            self.assertEqual(d_mid["case_index"], 1)
            self.assertEqual(d_mid["entry"], "nonexistent_fn")

            # 8. Valid symlink to a regular file is intentionally supported for both binary and cases
            bin_link = td_path / "ret42_link.dll"
            bin_link.symlink_to(ret_pe)
            cases_link = td_path / "valid_link.json"
            cases_link.symlink_to(valid_p)
            r_link = _run_cli("verify", str(bin_link), "--cases", str(cases_link), "--json")
            self.assertEqual(r_link.returncode, 0, r_link.stderr or r_link.stdout)
            self.assertEqual(json.loads(r_link.stdout)["passed_cases"], 1)

            # 9. Deterministic forced-swap to FIFO right at os.open for BOTH binary and cases readers:
            #    verifies non-blocking open + fstat on the opened descriptor never hangs and never accepts FIFO data.
            real_open = os.open

            for target_role in ("cases", "binary"):
                with self.subTest(forced_swap=target_role):
                    swap_target = td_path / f"swap_{target_role}"
                    if target_role == "cases":
                        swap_target.write_text(json.dumps([{"entry": "_entry", "expected": 42}]), encoding="utf-8")
                    else:
                        swap_target.write_bytes(ret_pe.read_bytes())
                    swapped = False

                    def swap_to_fifo_on_open(p, flags, *a, **kw):
                        nonlocal swapped
                        if Path(p) == swap_target and not swapped:
                            swapped = True
                            swap_target.unlink()
                            os.mkfifo(swap_target)
                        return real_open(p, flags, *a, **kw)

                    buf = io.StringIO()
                    cli_args = (
                        ["verify", str(ret_pe), "--cases", str(swap_target), "--json"]
                        if target_role == "cases"
                        else ["verify", str(swap_target), "--cases", str(valid_p), "--json"]
                    )
                    with mock.patch.object(mantle_dropin.os, "open", side_effect=swap_to_fifo_on_open):
                        with contextlib.redirect_stdout(buf):
                            rc_swap = mantle_dropin.main(cli_args)
                    self.assertTrue(swapped)
                    self.assertEqual(rc_swap, mantle_dropin.EXIT_ERROR)
                    d_swap = json.loads(buf.getvalue())
                    self.assertEqual(d_swap["status"], "error")
                    self.assertEqual(d_swap["error_type"], "ValueError")
                    self.assertIn("regular file", d_swap["error"])

            # 10. Deeply nested JSON cases file fails closed via actual CLI with structured JSON error and no traceback
            deep_p = td_path / "deep.json"
            deep_p.write_text("[" * 10000 + "]" * 10000, encoding="utf-8")
            r_deep = _run_cli("verify", str(ret_pe), "--cases", str(deep_p), "--json")
            self.assertEqual(r_deep.returncode, mantle_dropin.EXIT_ERROR)
            self.assertEqual(r_deep.stderr, "")
            d_deep = json.loads(r_deep.stdout)
            self.assertEqual(d_deep["status"], "error")
            self.assertEqual(d_deep["error_type"], "ValueError")
            self.assertIn("invalid cases JSON", d_deep["error"])

    def test_read_regular_file_fails_closed_when_o_nonblock_unavailable(self) -> None:
        """Missing os.O_NONBLOCK fails closed before calling os.open (no silent blocking fallback)."""
        import contextlib
        import io
        import os
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="test-mantle-dropin-nonblock-") as td:
            td_path = Path(td)
            ret_pe = td_path / "ret42.dll"
            ret_pe.write_bytes(
                build_minimal_pe32plus(bytes.fromhex("b8 2a 00 00 00 c3"), exports={"_entry": 0}, entry_offset=0)
            )
            cases_p = td_path / "cases.json"
            cases_p.write_text(json.dumps([{"entry": "_entry", "expected": 42}]), encoding="utf-8")

            with mock.patch.object(mantle_dropin.os, "O_NONBLOCK", None), mock.patch.object(
                mantle_dropin.os,
                "open",
                side_effect=AssertionError("os.open must not be called without O_NONBLOCK"),
            ):
                with self.assertRaisesRegex(OSError, "O_NONBLOCK"):
                    mantle_dropin._read_regular_file(str(ret_pe), "binary", 1024)

                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = mantle_dropin.main(["verify", str(ret_pe), "--cases", str(cases_p), "--json"])
                self.assertEqual(rc, mantle_dropin.EXIT_ERROR)
                d = json.loads(buf.getvalue())
                self.assertEqual(d["status"], "error")
                self.assertEqual(d["error_type"], "OSError")
                self.assertIn("O_NONBLOCK", d["error"])

            class _OsWithoutNonblock:
                fspath = staticmethod(os.fspath)
                O_RDONLY = os.O_RDONLY
                O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

                @staticmethod
                def open(*_a, **_kw):
                    raise AssertionError("os.open must not be called without O_NONBLOCK")

            with mock.patch.object(mantle_dropin, "os", _OsWithoutNonblock):
                with self.assertRaisesRegex(OSError, "O_NONBLOCK"):
                    mantle_dropin._read_regular_file(str(ret_pe), "binary", 1024)


if __name__ == "__main__":
    unittest.main()
