#!/usr/bin/env python3
"""Anvil Closed-Loop MOM Optimization Verifier.

Closes the loop:
  Mantle/Sigil source -> Anvil -> ELF64 .o + native executable
  -> lift emitted .o BACK into MOM (elf_lifter.py)
  -> independently execute lifted MOM (MicroopInterpreter)
  -> assert exact parity against native oracle / expected values
  -> report measured resource metrics (.text bytes, static microops, dynamic steps).

Can also compare two compilers (--baseline vs --candidate) to prove that an
optimization pass preserves exact semantics while reducing code size or dynamic steps.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from ubeloer_compile import default_compiler
from ubeloer_primitives.self_compiler.mom import MicroopInterpreter, lift_elf64_to_mom


def _elf_text_size(obj_bytes: bytes) -> int:
    """Read the .text section sh_size from an ELF64 relocatable object."""
    if len(obj_bytes) < 64 or obj_bytes[:4] != b"\x7fELF":
        return 0
    e_shoff = struct.unpack_from("<Q", obj_bytes, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", obj_bytes, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return 0
    shstr_off = struct.unpack_from("<Q", obj_bytes, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    shstr_sz = struct.unpack_from("<Q", obj_bytes, e_shoff + e_shstrndx * e_shentsize + 32)[0]
    shstr = obj_bytes[shstr_off : shstr_off + shstr_sz]
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from("<I", obj_bytes, off)[0]
        end = shstr.find(b"\x00", sh_name)
        name = shstr[sh_name:end].decode("ascii", errors="replace") if end != -1 else ""
        if name == ".text":
            return struct.unpack_from("<Q", obj_bytes, off + 32)[0]
    return 0


def verify_source_closed_loop(
    compiler: Path,
    src_path: Path,
    fn_name: str,
    cases: List[Tuple[List[int], int]],
    timeout: int = 60,
    max_steps: int = 200000,
) -> Dict[str, Any]:
    """Compile src -> .o + exe, lift .o -> MOM, verify all cases, return metrics."""
    with tempfile.TemporaryDirectory(prefix="anvil-verify-opt-") as td:
        tmp = Path(td)
        obj_path = tmp / "unit.o"
        exe_path = tmp / "unit"

        r_obj = subprocess.run(
            [str(compiler), str(src_path), str(obj_path)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if r_obj.returncode != 0 or not obj_path.is_file():
            raise RuntimeError(f"Anvil .o compile failed (rc={r_obj.returncode}): {r_obj.stderr.strip()}")

        r_exe = subprocess.run(
            [str(compiler), str(src_path), str(exe_path)],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if r_exe.returncode != 0 or not exe_path.is_file():
            raise RuntimeError(f"Anvil exe compile failed (rc={r_exe.returncode}): {r_exe.stderr.strip()}")

        exe_run = subprocess.run([str(exe_path)], capture_output=True, text=True, timeout=timeout)
        obj_bytes = obj_path.read_bytes()
        text_bytes = _elf_text_size(obj_bytes)
        crate = lift_elf64_to_mom(obj_bytes, module_name=src_path.stem)

        target_fn = None
        for m in crate.modules:
            for fn in m.functions:
                if fn.name == fn_name:
                    target_fn = fn
                    break
        if target_fn is None:
            avail = [fn.name for m in crate.modules for fn in m.functions]
            raise RuntimeError(f"Function `{fn_name}` not found in lifted MOM (available: {avail})")

        class _BoundedInterp(MicroopInterpreter):
            MAX_STEPS = max_steps

        total_steps = 0
        mismatches = []
        for args, expected in cases:
            interp = _BoundedInterp()
            actual = interp.run(crate, fn_name, list(args))
            total_steps += interp._steps
            if actual != expected:
                mismatches.append({"args": args, "expected": expected, "actual": actual})

        return {
            "ok": len(mismatches) == 0,
            "compiler": str(compiler),
            "source": str(src_path),
            "function": fn_name,
            "cases_checked": len(cases),
            "mismatches": mismatches,
            "native_exit_code": exe_run.returncode,
            "obj_bytes": len(obj_bytes),
            "text_bytes": text_bytes,
            "lifted_microops": len(target_fn.microops),
            "total_dynamic_steps": total_steps,
        }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="Mantle/Sigil source file")
    parser.add_argument("--fn", required=True, help="Function name to lift and verify")
    parser.add_argument(
        "--case",
        action="append",
        required=True,
        help="Verification case as 'arg1,arg2,...=expected' (repeatable)",
    )
    parser.add_argument("--compiler", type=Path, default=None, help="Anvil compiler path")
    parser.add_argument("--baseline", type=Path, default=None, help="Optional baseline compiler for A/B delta")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    fixed_argv: List[str] = []
    i = 0
    while i < len(raw_argv):
        if raw_argv[i] == "--case" and i + 1 < len(raw_argv):
            nxt = raw_argv[i + 1]
            if nxt.startswith("-") and not nxt.startswith("--"):
                fixed_argv.append("--case=" + nxt)
                i += 2
                continue
        fixed_argv.append(raw_argv[i])
        i += 1
    args = parser.parse_args(fixed_argv)

    cases: List[Tuple[List[int], int]] = []
    for raw in args.case:
        lhs, rhs = raw.split("=", 1)
        arg_list = [int(x.strip()) for x in lhs.split(",") if x.strip()]
        cases.append((arg_list, int(rhs.strip())))

    compiler = args.compiler.resolve() if args.compiler else default_compiler()
    cand = verify_source_closed_loop(compiler, args.source.resolve(), args.fn, cases)
    out: Dict[str, Any] = {"candidate": cand}

    if args.baseline:
        base = verify_source_closed_loop(args.baseline.resolve(), args.source.resolve(), args.fn, cases)
        out["baseline"] = base
        out["delta"] = {
            "text_bytes": cand["text_bytes"] - base["text_bytes"],
            "lifted_microops": cand["lifted_microops"] - base["lifted_microops"],
            "total_dynamic_steps": cand["total_dynamic_steps"] - base["total_dynamic_steps"],
        }

    if args.json:
        print(json.dumps(out, indent=2))
    else:
        status = "PASS" if cand["ok"] else "FAIL"
        print(
            f"CLOSED-LOOP [{status}] fn={cand['function']} cases={cand['cases_checked']} "
            f"text={cand['text_bytes']}B lifted_mops={cand['lifted_microops']} "
            f"dynamic_steps={cand['total_dynamic_steps']}"
        )
        if "delta" in out:
            d = out["delta"]
            print(
                f"  DELTA vs baseline: text={d['text_bytes']:+d}B "
                f"lifted_mops={d['lifted_microops']:+d} dynamic_steps={d['total_dynamic_steps']:+d}"
            )
        for mm in cand["mismatches"]:
            print(f"  MISMATCH args={mm['args']}: expected={mm['expected']} actual={mm['actual']}", file=sys.stderr)

    return 0 if cand["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
