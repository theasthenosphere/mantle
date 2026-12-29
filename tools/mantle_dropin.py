#!/usr/bin/env python3
"""
Mantle MOM -- Drop-In Foreign Binary CLI
========================================
Inspect, materialize, and natively execute dropped-in x86-64 Linux ELF64 or
Windows PE32+ binaries through the Mantle MOM lifter and native materializer.

Subcommands:
  inspect     Lift a binary without executing it and report format, target ABI,
              lifted functions, and data-segment metadata.
  materialize Lift and materialize a standalone Linux x86-64 ELF64 binary via
              `native_dropin.materialize_dropin_binary`, validate it with
              `ubeloer_compile.validate_linux_elf`, and atomically write it to
              `--output` (refusing to overwrite existing files unless `--force`).
  run         Materialize into a temporary directory, validate, execute ONLY
              the materialized ELF64 with a timeout, and optionally cross-check
              64-bit RAX parity against `MicroopInterpreter` (`--verify-mom`).

Exit codes:
  0   Success
  1   Input / format / lift / materialization / CLI / output-write error
  2   Materialized native process execution failure (non-zero exit / bad stdout)
  3   MOM interpreter parity mismatch (`--verify-mom`)
  124 Materialized native process timed out (`--timeout`)
"""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import stat
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
for _p in (str(REPO_ROOT), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from ubeloer_compile import validate_linux_elf
from ubeloer_primitives.self_compiler.mom.dropin_runner import (
    DropinError,
    detect_binary_format,
    lift_dropin_binary,
    run_dropin_binary,
)
from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary
from ubeloer_primitives.self_compiler.mom.native_materialize import MaterializeError

_MASK64 = 0xFFFFFFFFFFFFFFFF
EXIT_ERROR = 1
EXIT_PROC_FAIL = 2
EXIT_PARITY_FAIL = 3
EXIT_TIMEOUT = 124


def _to_i64(u: int) -> int:
    u &= _MASK64
    return u - (1 << 64) if (u & (1 << 63)) else u


def _parse_int_arg(raw: str) -> int:
    try:
        return int(raw.strip(), 0)
    except ValueError as exc:
        raise ValueError(f"invalid integer argument {raw!r}") from exc


def _parse_timeout(raw: str) -> float:
    try:
        val = float(raw)
    except ValueError as exc:
        raise ValueError(f"invalid timeout {raw!r}") from exc
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"timeout must be a positive finite number, got {raw!r}")
    return val


_MAX_BINARY_BYTES = 64 * 1024 * 1024
_MAX_CASES_BYTES = 16 * 1024 * 1024
_MAX_VERIFY_CASES = 4096
_MAX_ENTRY_ARGS = 64


def _read_regular_file(path_str: str, label: str, max_bytes: int) -> bytes:
    if not isinstance(path_str, str) or not path_str or "\x00" in path_str:
        raise ValueError(f"invalid {label} path")
    path = Path(path_str)
    o_nonblock = getattr(os, "O_NONBLOCK", None)
    if o_nonblock is None:
        raise OSError(
            getattr(errno, "ENOTSUP", errno.ENOSYS),
            "Platform lacks os.O_NONBLOCK required for non-blocking regular-file open",
        )
    flags = os.O_RDONLY | o_nonblock | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(os.fspath(path), flags)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"{label} not found: {path}") from exc
    except IsADirectoryError as exc:
        raise IsADirectoryError(f"{label} path is a directory: {path}") from exc
    except OSError as exc:
        if exc.errno == errno.ENXIO:
            raise ValueError(f"{label} must be a regular file: {path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(f"{label} path is a directory: {path}")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds maximum size of {max_bytes} bytes: {path}")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeds maximum size of {max_bytes} bytes: {path}")
    return data


def _read_binary(path_str: str) -> bytes:
    return _read_regular_file(path_str, "input binary", _MAX_BINARY_BYTES)


def _emit(payload: Dict[str, Any], as_json: bool, text_lines: Sequence[str]) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for line in text_lines:
            print(line)


def _emit_error(
    args: argparse.Namespace,
    exit_code: int,
    message: str,
    error_type: str,
    extra: Optional[Dict[str, Any]] = None,
) -> int:
    if getattr(args, "json", False):
        payload: Dict[str, Any] = {
            "status": "error",
            "command": getattr(args, "subcmd", None),
            "binary": str(getattr(args, "binary", "")) if hasattr(args, "binary") else None,
            "exit_code": exit_code,
            "error_type": error_type,
            "error": message,
        }
        if extra:
            payload.update(extra)
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"error: {message}", file=sys.stderr)
    return exit_code


def _fmt_str(fmt: Any) -> str:
    return str(fmt.value) if hasattr(fmt, "value") else str(fmt)


def _cmd_inspect(args: argparse.Namespace) -> int:
    data = _read_binary(args.binary)
    fmt, crate = lift_dropin_binary(data, module_name=Path(args.binary).stem or "dropin")
    fmt_name = _fmt_str(fmt)
    mod = crate.modules[0]
    fn_names = [fn.name for fn in mod.functions]
    fn_op_counts = {fn.name: len(fn.microops) for fn in mod.functions}
    total_ops = sum(fn_op_counts.values())
    data_size = len(mod.data_segment.data) if mod.data_segment is not None else 0
    data_base = mod.data_segment.data_base if mod.data_segment is not None else None
    payload = {
        "status": "ok",
        "command": "inspect",
        "binary": str(args.binary),
        "format": fmt_name,
        "target": crate.target.name,
        "functions": fn_names,
        "function_count": len(fn_names),
        "function_op_counts": fn_op_counts,
        "total_ops": total_ops,
        "data_size": data_size,
        "data_base": f"0x{data_base:x}" if data_base is not None else None,
    }
    lines = [
        f"format: {fmt_name}",
        f"target: {crate.target.name}",
        f"functions ({len(fn_names)}): {', '.join(fn_names) if fn_names else '(none)'}",
        f"total_ops: {total_ops}",
        f"data_segment: {data_size} bytes" + (f" @ 0x{data_base:x}" if data_base is not None else ""),
    ]
    _emit(payload, args.json, lines)
    return 0


def _cmd_materialize(args: argparse.Namespace) -> int:
    int_args = [_parse_int_arg(a) for a in (args.arg or [])]
    data = _read_binary(args.binary)
    fmt = detect_binary_format(data)
    if fmt is None:
        raise DropinError("Unsupported dropped-in binary format (expected ELF64 or PE32+)")
    fmt_name = _fmt_str(fmt)

    if not isinstance(args.output, str) or not args.output or "\x00" in args.output:
        raise ValueError("invalid output path")
    out_path = Path(args.output)
    try:
        lst = os.lstat(out_path)
    except FileNotFoundError:
        lst = None
    if lst is not None:
        if stat.S_ISLNK(lst.st_mode):
            raise ValueError(f"output path must not be a symlink: {out_path}")
        if stat.S_ISDIR(lst.st_mode):
            raise IsADirectoryError(f"output path is a directory: {out_path}")
        if not stat.S_ISREG(lst.st_mode):
            raise ValueError(f"output path must be a regular file: {out_path}")
        if not args.force:
            raise FileExistsError(
                f"output path already exists (pass --force to overwrite): {out_path}"
            )
    parent = out_path.parent
    if not parent.exists():
        raise FileNotFoundError(f"output parent directory does not exist: {parent}")
    if not parent.is_dir():
        raise NotADirectoryError(f"output parent is not a directory: {parent}")

    elf_bytes = materialize_dropin_binary(
        data,
        entry=args.entry,
        args=int_args,
        module_name=Path(args.binary).stem or "dropin",
    )

    tmp_path: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".mantle-dropin-", suffix=".tmp", dir=str(parent))
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as fh:
            fh.write(elf_bytes)
        os.chmod(tmp_path, 0o755)
        validate_linux_elf(tmp_path)
        os.replace(tmp_path, out_path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    payload = {
        "status": "ok",
        "command": "materialize",
        "binary": str(args.binary),
        "format": fmt_name,
        "entry": args.entry,
        "args": int_args,
        "output": str(out_path),
        "bytes": len(elf_bytes),
    }
    lines = [
        f"format: {fmt_name}",
        f"entry: {args.entry}",
        f"output: {out_path} ({len(elf_bytes)} bytes, ELF64 validated)",
    ]
    _emit(payload, args.json, lines)
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    int_args = [_parse_int_arg(a) for a in (args.arg or [])]
    timeout = _parse_timeout(args.timeout)
    data = _read_binary(args.binary)
    fmt = detect_binary_format(data)
    if fmt is None:
        raise DropinError("Unsupported dropped-in binary format (expected ELF64 or PE32+)")
    fmt_name = _fmt_str(fmt)

    elf_bytes = materialize_dropin_binary(
        data,
        entry=args.entry,
        args=int_args,
        module_name=Path(args.binary).stem or "dropin",
    )

    with tempfile.TemporaryDirectory(prefix="mantle-dropin-run-") as td:
        bin_path = Path(td) / "materialized_dropin"
        bin_path.write_bytes(elf_bytes)
        os.chmod(bin_path, 0o755)
        validate_linux_elf(bin_path)
        try:
            proc = subprocess.run(
                [str(bin_path)],
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return _emit_error(
                args,
                EXIT_TIMEOUT,
                f"materialized native process timed out after {timeout:.3g}s (entry={args.entry!r})",
                "TimeoutError",
                extra={"format": fmt_name, "entry": args.entry, "timeout_seconds": timeout},
            )

    if proc.returncode != 0:
        return _emit_error(
            args,
            EXIT_PROC_FAIL,
            f"materialized native process failed with exit code {proc.returncode} "
            f"(entry={args.entry!r}, stderr={proc.stderr!r})",
            "ProcessError",
            extra={"format": fmt_name, "entry": args.entry, "returncode": proc.returncode},
        )

    if len(proc.stdout) != 8:
        return _emit_error(
            args,
            EXIT_PROC_FAIL,
            f"materialized native process wrote {len(proc.stdout)} bytes on stdout "
            f"(expected 8-byte RAX)",
            "ProcessOutputError",
            extra={"format": fmt_name, "entry": args.entry, "stdout_bytes": len(proc.stdout)},
        )

    native_u64 = struct.unpack("<Q", proc.stdout)[0]
    native_i64 = _to_i64(native_u64)

    mom_verified = False
    mom_u64: Optional[int] = None
    if args.verify_mom:
        _, mom_raw = run_dropin_binary(
            data,
            entry=args.entry,
            args=int_args,
            module_name=Path(args.binary).stem or "dropin",
        )
        mom_u64 = mom_raw & _MASK64
        if native_u64 != mom_u64:
            return _emit_error(
                args,
                EXIT_PARITY_FAIL,
                f"MOM parity mismatch for entry={args.entry!r}: "
                f"native=0x{native_u64:016x} ({native_i64}) != "
                f"mom=0x{mom_u64:016x} ({_to_i64(mom_u64)})",
                "ParityMismatchError",
                extra={
                    "format": fmt_name,
                    "entry": args.entry,
                    "native_u64": native_u64,
                    "mom_u64": mom_u64,
                },
            )
        mom_verified = True

    payload: Dict[str, Any] = {
        "status": "ok",
        "command": "run",
        "binary": str(args.binary),
        "format": fmt_name,
        "entry": args.entry,
        "args": int_args,
        "rax_u64": native_u64,
        "rax_i64": native_i64,
        "rax_hex": f"0x{native_u64:016x}",
        "mom_verified": mom_verified,
    }
    if mom_verified and mom_u64 is not None:
        payload["mom_u64"] = mom_u64
    lines = [
        f"format: {fmt_name}",
        f"entry: {args.entry}",
        f"rax: 0x{native_u64:016x} (i64={native_i64}, u64={native_u64})",
    ]
    if mom_verified:
        lines.append("verify_mom: PASS (bit-exact parity)")
    _emit(payload, args.json, lines)
    return 0


_VERIFY_CASE_KEYS = frozenset({"entry", "args", "expected"})
_MIN_I64 = -(1 << 63)


def _validate_int64_value(val: Any, label: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{label} must be an integer, got {type(val).__name__}")
    if val < _MIN_I64 or val > _MASK64:
        raise ValueError(f"{label} out of 64-bit integer range: {val}")
    return val


def _reject_duplicate_json_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    obj: Dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key {key!r}")
        obj[key] = val
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token!r} is not allowed")


def _load_verify_cases(cases_path_str: str, verify_mom: bool) -> List[Dict[str, Any]]:
    raw_bytes = _read_regular_file(cases_path_str, "cases file", _MAX_CASES_BYTES)
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"cases file is not valid UTF-8: {exc}") from exc
    try:
        raw = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"invalid cases JSON: {exc}") from exc
    if not isinstance(raw, list) or not raw:
        raise ValueError("cases JSON must be a non-empty list of case objects")
    if len(raw) > _MAX_VERIFY_CASES:
        raise ValueError(f"too many cases in manifest ({len(raw)} > {_MAX_VERIFY_CASES})")
    parsed: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"case[{idx}]: expected object, got {type(item).__name__}")
        unknown = set(item) - _VERIFY_CASE_KEYS
        if unknown:
            raise ValueError(f"case[{idx}]: unknown keys {sorted(unknown)}")
        entry = item.get("entry")
        if (
            not isinstance(entry, str)
            or not entry
            or entry != entry.strip()
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in entry)
        ):
            raise ValueError(
                f"case[{idx}]: 'entry' must be a non-empty printable string without leading/trailing whitespace"
            )
        raw_args = item.get("args", [])
        if not isinstance(raw_args, list):
            raise ValueError(f"case[{idx}]: 'args' must be a list of integers")
        if len(raw_args) > _MAX_ENTRY_ARGS:
            raise ValueError(f"case[{idx}]: too many arguments ({len(raw_args)} > {_MAX_ENTRY_ARGS})")
        int_args = [_validate_int64_value(v, f"case[{idx}].args[{j}]") for j, v in enumerate(raw_args)]
        has_expected = "expected" in item
        expected_val: Optional[int] = None
        if has_expected:
            expected_val = _validate_int64_value(item["expected"], f"case[{idx}].expected")
        elif not verify_mom:
            raise ValueError(f"case[{idx}]: must provide 'expected' or pass --verify-mom")
        parsed.append({
            "case_index": idx,
            "entry": entry,
            "args": int_args,
            "has_expected": has_expected,
            "expected": expected_val,
        })
    return parsed


def _cmd_verify(args: argparse.Namespace) -> int:
    timeout = _parse_timeout(args.timeout)
    cases = _load_verify_cases(args.cases, verify_mom=bool(args.verify_mom))
    data = _read_binary(args.binary)
    fmt = detect_binary_format(data)
    if fmt is None:
        raise DropinError("Unsupported dropped-in binary format (expected ELF64 or PE32+)")
    fmt_name = _fmt_str(fmt)
    mod_name = Path(args.binary).stem or "dropin"

    results: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="mantle-dropin-verify-") as td:
        td_path = Path(td)
        for case in cases:
            idx = case["case_index"]
            entry = case["entry"]
            int_args = case["args"]
            try:
                elf_bytes = materialize_dropin_binary(
                    data,
                    entry=entry,
                    args=int_args,
                    module_name=mod_name,
                )
                bin_path = td_path / f"case_{idx}"
                bin_path.write_bytes(elf_bytes)
                os.chmod(bin_path, 0o755)
                validate_linux_elf(bin_path)
            except (DropinError, MaterializeError, ValueError) as exc:
                return _emit_error(
                    args,
                    EXIT_ERROR,
                    f"case[{idx}] (entry={entry!r}): {exc}",
                    type(exc).__name__,
                    extra={
                        "format": fmt_name,
                        "case_index": idx,
                        "entry": entry,
                    },
                )
            try:
                proc = subprocess.run([str(bin_path)], capture_output=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return _emit_error(
                    args,
                    EXIT_TIMEOUT,
                    f"case[{idx}] (entry={entry!r}): materialized native process timed out after {timeout:.3g}s",
                    "TimeoutError",
                    extra={
                        "format": fmt_name,
                        "case_index": idx,
                        "entry": entry,
                        "timeout_seconds": timeout,
                    },
                )
            if proc.returncode != 0:
                return _emit_error(
                    args,
                    EXIT_PROC_FAIL,
                    f"case[{idx}] (entry={entry!r}): materialized native process failed with exit code "
                    f"{proc.returncode} (stderr={proc.stderr!r})",
                    "ProcessError",
                    extra={
                        "format": fmt_name,
                        "case_index": idx,
                        "entry": entry,
                        "returncode": proc.returncode,
                    },
                )
            if len(proc.stdout) != 8:
                return _emit_error(
                    args,
                    EXIT_PROC_FAIL,
                    f"case[{idx}] (entry={entry!r}): materialized native process wrote {len(proc.stdout)} "
                    f"bytes on stdout (expected 8-byte RAX)",
                    "ProcessOutputError",
                    extra={
                        "format": fmt_name,
                        "case_index": idx,
                        "entry": entry,
                        "stdout_bytes": len(proc.stdout),
                    },
                )
            native_u64 = struct.unpack("<Q", proc.stdout)[0]
            native_i64 = _to_i64(native_u64)

            row: Dict[str, Any] = {
                "case_index": idx,
                "entry": entry,
                "args": int_args,
                "rax_u64": native_u64,
                "rax_i64": native_i64,
                "rax_hex": f"0x{native_u64:016x}",
            }
            if case["has_expected"]:
                exp_u64 = case["expected"] & _MASK64
                if native_u64 != exp_u64:
                    return _emit_error(
                        args,
                        EXIT_PARITY_FAIL,
                        f"case[{idx}] (entry={entry!r}): oracle mismatch: "
                        f"native=0x{native_u64:016x} ({native_i64}) != "
                        f"expected=0x{exp_u64:016x} ({case['expected']})",
                        "OracleMismatchError",
                        extra={
                            "format": fmt_name,
                            "case_index": idx,
                            "entry": entry,
                            "native_u64": native_u64,
                            "expected_u64": exp_u64,
                        },
                    )
                row["expected_u64"] = exp_u64
            if args.verify_mom:
                _, mom_raw = run_dropin_binary(
                    data,
                    entry=entry,
                    args=int_args,
                    module_name=mod_name,
                )
                mom_u64 = mom_raw & _MASK64
                if native_u64 != mom_u64:
                    return _emit_error(
                        args,
                        EXIT_PARITY_FAIL,
                        f"case[{idx}] (entry={entry!r}): MOM parity mismatch: "
                        f"native=0x{native_u64:016x} ({native_i64}) != "
                        f"mom=0x{mom_u64:016x} ({_to_i64(mom_u64)})",
                        "ParityMismatchError",
                        extra={
                            "format": fmt_name,
                            "case_index": idx,
                            "entry": entry,
                            "native_u64": native_u64,
                            "mom_u64": mom_u64,
                        },
                    )
                row["mom_u64"] = mom_u64
            results.append(row)

    payload = {
        "status": "ok",
        "command": "verify",
        "binary": str(args.binary),
        "format": fmt_name,
        "total_cases": len(results),
        "passed_cases": len(results),
        "mom_verified": bool(args.verify_mom),
        "cases": results,
    }
    lines = [
        f"format: {fmt_name}",
        f"verified: {len(results)}/{len(results)} cases passed"
        + (" (with --verify-mom)" if args.verify_mom else ""),
    ]
    _emit(payload, args.json, lines)
    return 0


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mantle_dropin.py",
        description="Inspect, materialize, and natively run dropped-in ELF64/PE32+ binaries via Mantle MOM.",
    )
    sub = p.add_subparsers(dest="subcmd", required=True)

    p_ins = sub.add_parser("inspect", help="Lift a binary without executing it and report metadata.")
    p_ins.add_argument("binary", help="Path to dropped-in ELF64 or PE32+ binary.")
    p_ins.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_ins.set_defaults(func=_cmd_inspect)

    p_mat = sub.add_parser("materialize", help="Materialize a standalone native Linux ELF64 executable.")
    p_mat.add_argument("binary", help="Path to dropped-in ELF64 or PE32+ binary.")
    p_mat.add_argument("--entry", required=True, help="Exported/lifted entry function name.")
    p_mat.add_argument("--output", "-o", required=True, help="Destination path for materialized ELF64.")
    p_mat.add_argument("--arg", action="append", default=[], help="Entry integer argument (repeatable; dec or 0x hex).")
    p_mat.add_argument("--force", action="store_true", help="Overwrite existing destination file.")
    p_mat.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_mat.set_defaults(func=_cmd_materialize)

    p_run = sub.add_parser("run", help="Materialize and execute natively on host x86-64 Linux.")
    p_run.add_argument("binary", help="Path to dropped-in ELF64 or PE32+ binary.")
    p_run.add_argument("--entry", required=True, help="Exported/lifted entry function name.")
    p_run.add_argument("--arg", action="append", default=[], help="Entry integer argument (repeatable; dec or 0x hex).")
    p_run.add_argument("--verify-mom", action="store_true", help="Cross-check 64-bit RAX parity against MicroopInterpreter.")
    p_run.add_argument("--timeout", default="10", help="Native execution timeout in seconds (default: 10).")
    p_run.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_run.set_defaults(func=_cmd_run)

    p_ver = sub.add_parser("verify", help="Verify a JSON batch of test vectors natively against expected oracles and/or MOM.")
    p_ver.add_argument("binary", help="Path to dropped-in ELF64 or PE32+ binary.")
    p_ver.add_argument("--cases", required=True, help="Path to JSON file containing a non-empty list of case objects.")
    p_ver.add_argument("--verify-mom", action="store_true", help="Cross-check each case's 64-bit RAX against MicroopInterpreter.")
    p_ver.add_argument("--timeout", default="10", help="Per-case native execution timeout in seconds (default: 10).")
    p_ver.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_ver.set_defaults(func=_cmd_verify)

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (DropinError, MaterializeError, OSError, ValueError) as exc:
        return _emit_error(args, EXIT_ERROR, str(exc), type(exc).__name__)


if __name__ == "__main__":
    sys.exit(main())
