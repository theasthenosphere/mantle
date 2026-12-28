#!/usr/bin/env python3
"""Multi-case closed-loop MOM verification suite against the Mantle/Sigil compiler.

For every source program:
  compiler source -> relocatable ELF64 .o and native executable
  native executable -> check independently-derived expected exit status
  .o -> lift back to MOM (elf_lifter) -> execute in MicroopInterpreter
       -> check every function/case against independently-derived expected values
Also reports .text bytes, lifted microop count, and dynamic interpreter steps.

By default uses /tmp/mantle_ms/latest_seed when present (the active partner
seed during the optimization campaign), else the repo seed from CURRENT_SEED.
Override with MANTLE_OPT_COMPILER or UBELOER_TEST_COMPILER.

CLI:
  python3 tools/test_opt_closed_loop.py [--compiler PATH]
  python3 tools/test_opt_closed_loop.py --compare BASELINE OPT

`--compare` runs all 5 suites against two compiler binaries, asserts identical
function outputs across every case, and prints a before/after table of .text
bytes, lifted microops, and dynamic MOM interpreter steps.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from anvil_verify_opt import _elf_text_size  # noqa: E402
from ubeloer_compile import default_compiler  # noqa: E402
from ubeloer_primitives.self_compiler.mom import MicroopInterpreter, lift_elf64_to_mom  # noqa: E402

LATEST_SEED = Path("/tmp/mantle_ms/latest_seed")


def _select_compiler() -> Path:
    override = os.environ.get("MANTLE_OPT_COMPILER") or os.environ.get("UBELOER_TEST_COMPILER")
    if override:
        return Path(override)
    if LATEST_SEED.is_file():
        return LATEST_SEED
    return default_compiler()


def _s64(v: int) -> int:
    v &= (1 << 64) - 1
    return v - (1 << 64) if v >= (1 << 63) else v


def _u64(v: int) -> int:
    return v & ((1 << 64) - 1)


def _s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - (1 << 32) if v >= (1 << 31) else v


def _u32(v: int) -> int:
    return v & 0xFFFFFFFF


def _trunc_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    return q if (a >= 0) == (b >= 0) else -q


def _trunc_rem(a: int, b: int) -> int:
    return a - _trunc_div(a, b) * b


# ---------------------------------------------------------------------------
# Source programs and independently-derived expectations (Python mirrors).
# ---------------------------------------------------------------------------

PROGRAM_LOOPS = r"""
fn compute_kernel(n: i64, stride: i64) -> i64 {
    let mut acc: i64 = 0;
    let mut i: i64 = 0;
    while i < n {
        let idx = i * 8;
        let scaled = (idx + 0) * 1;
        let mix = (scaled ^ 0) + (i * 16) + stride;
        acc = acc + mix;
        i = i + 1;
    }
    acc
}

fn dot_poly(n: i64) -> i64 {
    let mut s: i64 = 0;
    let mut i: i64 = 0;
    while i < n {
        let a = i * 4 + 1;
        let b = i * 2 + 3;
        s = s + (a * b);
        i = i + 1;
    }
    s
}

fn main() -> i32 {
    ((compute_kernel(10, 3) + dot_poly(5)) & 127) as i32
}
"""

PROGRAM_BRANCH_BITS = r"""
fn classify(a: i64, b: i64) -> i64 {
    let mut r: i64 = 0;
    if a < b { r = r + 1; }
    if a == b { r = r + 4; } else { r = r + 8; }
    if a > 0 {
        if b < 0 { r = r + 16; }
    }
    if (a & 1) != 0 { r = r + 32; }
    if a >= 0 { r = r + 64; } else {
        if b == 0 { r = r + 64; }
    }
    r
}

fn clamp(x: i64, lo: i64, hi: i64) -> i64 {
    if x < lo { return lo; }
    if x > hi { return hi; }
    x
}

fn absdiff(a: i64, b: i64) -> i64 {
    if a >= b { a - b } else { b - a }
}

fn bitmix(x: i64, y: i64) -> i64 {
    let a = (x ^ y) & 0xFFFF;
    let b = (x | y) << 2;
    let c = (b >> 1) ^ a;
    (c ^ (x * 3)) + (y / 3)
}

fn main() -> i32 {
    (classify(3, -2) + clamp(10, 0, 5) + absdiff(2, 9)) as i32
}
"""

PROGRAM_DIVISION = r"""
fn div_s(a: i64, b: i64) -> i64 { a / b }
fn rem_s(a: i64, b: i64) -> i64 { a % b }
fn div_u(a: u64, b: u64) -> u64 { a / b }
fn rem_u(a: u64, b: u64) -> u64 { a % b }

fn main() -> i32 {
    ((div_s(100, 7) + rem_s(100, 7) + (div_u(100, 7) as i64) + (rem_u(100, 7) as i64)) & 127) as i32
}
"""

PROGRAM_STATICS = r"""
static mut ACC: i64 = 0;
static mut COUNT: i64 = 0;

fn step(x: i64) -> i64 {
    ACC = ACC + x;
    COUNT = COUNT + 1;
    ACC
}

fn pair_sum(a: i64, b: i64) -> i64 {
    step(a) + step(b)
}

fn main() -> i32 {
    (step(4) + step(9) + COUNT) as i32
}
"""

PROGRAM_WIDTHS = r"""
fn mix16(a: i16, b: i16) -> i32 {
    let c: i16 = a + b;
    let d: i16 = c * 3;
    d as i32
}

fn roundtrip16(a: i16) -> i32 {
    let x: i16 = a;
    x as i32
}

fn mix8(a: u8, b: u8) -> u32 {
    let s: u8 = a + b;
    let x: u8 = a ^ b;
    (s as u32) + (x as u32)
}

fn main() -> i32 {
    (mix16(3, 4) + roundtrip16(-5) + (mix8(10, 20) as i32)) as i32
}
"""


def _expected_classify(a: int, b: int) -> int:
    r = 0
    if a < b:
        r += 1
    if a == b:
        r += 4
    else:
        r += 8
    if a > 0 and b < 0:
        r += 16
    if a & 1:
        r += 32
    if a >= 0 or b == 0:
        r += 64
    return r


def _expected_compute_kernel(n: int, stride: int) -> int:
    return sum(i * 8 + 0 + i * 16 + stride for i in range(max(n, 0)))


def _expected_dot_poly(n: int) -> int:
    return sum((i * 4 + 1) * (i * 2 + 3) for i in range(max(n, 0)))


def _expected_bitmix(x: int, y: int) -> int:
    a = (x ^ y) & 0xFFFF
    b = (x | y) << 2
    c = (b >> 1) ^ a
    return _s64((c ^ ((x * 3) & ((1 << 64) - 1))) + _trunc_div(y, 3))


def _programs() -> List[Dict[str, Any]]:
    return [
        {
            "name": "loops",
            "source": PROGRAM_LOOPS,
            "main_exit": (_expected_compute_kernel(10, 3) + _expected_dot_poly(5)) & 127,
            "functions": {
                "compute_kernel": (
                    "i64",
                    [
                        ([0, 3], 0),
                        ([1, 0], 0),
                        ([10, 3], _expected_compute_kernel(10, 3)),
                        ([25, -7], _expected_compute_kernel(25, -7)),
                    ],
                ),
                "dot_poly": (
                    "i64",
                    [
                        ([0], 0),
                        ([1], 3),
                        ([5], _expected_dot_poly(5)),
                        ([12], _expected_dot_poly(12)),
                    ],
                ),
                "main": ("i32", [([], (_expected_compute_kernel(10, 3) + _expected_dot_poly(5)) & 127)]),
            },
        },
        {
            "name": "branch_bits",
            "source": PROGRAM_BRANCH_BITS,
            "main_exit": _expected_classify(3, -2) + 5 + 7,
            "functions": {
                "classify": (
                    "i64",
                    [
                        ([a, b], _expected_classify(a, b))
                        for a, b in ((3, -2), (-3, -3), (0, 0), (4, 9), (-7, 0), (100, 50))
                    ],
                ),
                "clamp": (
                    "i64",
                    [
                        ([10, 0, 5], 5),
                        ([-4, 0, 5], 0),
                        ([3, 0, 5], 3),
                        ([-9, -10, -1], -9),
                    ],
                ),
                "absdiff": (
                    "i64",
                    [([10, 3], 7), ([3, 10], 7), ([7, 7], 0), ([-5, 4], 9)],
                ),
                "bitmix": (
                    "i64",
                    [
                        ([x, y], _expected_bitmix(x, y))
                        for x, y in ((0, 0), (0x1234, 0x5678), (-12345, 678), (255, -170))
                    ],
                ),
                "main": ("i32", [([], _expected_classify(3, -2) + 5 + 7)]),
            },
        },
        {
            "name": "division",
            "source": PROGRAM_DIVISION,
            "main_exit": (14 + 2 + 14 + 2) & 127,
            "functions": {
                "div_s": (
                    "i64",
                    [
                        ([100, 7], _trunc_div(100, 7)),
                        ([-100, 7], _trunc_div(-100, 7)),
                        ([100, -7], _trunc_div(100, -7)),
                        ([-100, -7], _trunc_div(-100, -7)),
                        ([0, 5], 0),
                    ],
                ),
                "rem_s": (
                    "i64",
                    [
                        ([100, 7], _trunc_rem(100, 7)),
                        ([-100, 7], _trunc_rem(-100, 7)),
                        ([100, -7], _trunc_rem(100, -7)),
                        ([-100, -7], _trunc_rem(-100, -7)),
                        ([0, 5], 0),
                    ],
                ),
                "div_u": (
                    "u64",
                    [
                        ([100, 7], 100 // 7),
                        ([(1 << 64) - 1, 3], ((1 << 64) - 1) // 3),
                        ([(1 << 63) + 12345, 0xFFFF], ((1 << 63) + 12345) // 0xFFFF),
                        ([0, 9], 0),
                    ],
                ),
                "rem_u": (
                    "u64",
                    [
                        ([100, 7], 100 % 7),
                        ([(1 << 64) - 1, 3], ((1 << 64) - 1) % 3),
                        ([(1 << 63) + 12345, 0xFFFF], ((1 << 63) + 12345) % 0xFFFF),
                        ([0, 9], 0),
                    ],
                ),
                "main": ("i32", [([], (14 + 2 + 14 + 2) & 127)]),
            },
        },
        {
            "name": "statics",
            "source": PROGRAM_STATICS,
            "main_exit": (4 + 13 + 2) & 127,
            "functions": {
                "step": ("i64", [([4], 4), ([-5], -5), ([0], 0)]),
                "pair_sum": ("i64", [([3, 4], 10), ([-2, 5], 1), ([0, 0], 0)]),
                "main": ("i32", [([], (4 + 13 + 2) & 127)]),
            },
        },
        {
            "name": "widths",
            "source": PROGRAM_WIDTHS,
            "main_exit": 21 - 5 + 60,
            "functions": {
                "mix16": (
                    "i32",
                    [
                        ([3, 4], 21),
                        ([-100, -50], _s32(-150 * 3)),
                        ([1000, -500], _s32(500 * 3)),
                    ],
                ),
                "roundtrip16": (
                    "i32",
                    [([-5], -5), ([0], 0), ([32767], 32767), ([-32768], -32768)],
                ),
                "mix8": (
                    "u32",
                    [
                        ([10, 20], (10 + 20) + (10 ^ 20)),
                        ([5, 7], (5 + 7) + (5 ^ 7)),
                        ([0, 1], 1 + 1),
                        ([100, 50], (100 + 50) + (100 ^ 50)),
                    ],
                ),
                "main": ("i32", [([], 21 - 5 + 60)]),
            },
        },
    ]


def _normalize(kind: str, value: int) -> int:
    if kind == "i64":
        return _s64(value)
    if kind == "u64":
        return _u64(value)
    if kind == "i32":
        return _s32(value)
    if kind == "u32":
        return _u32(value)
    raise ValueError(f"unknown result kind {kind}")


def run_closed_loop_suite(compiler: Path) -> Tuple[List[Dict[str, Any]], bool]:
    """Compile/lift/verify every program; return (per-program reports, all_ok)."""
    reports: List[Dict[str, Any]] = []
    all_ok = True

    with tempfile.TemporaryDirectory(prefix="mantle-opt-closed-loop-") as td:
        root = Path(td)
        for prog in _programs():
            src = root / f"{prog['name']}.ub"
            obj_path = root / f"{prog['name']}.o"
            exe_path = root / f"{prog['name']}.bin"
            src.write_text(prog["source"])

            report: Dict[str, Any] = {
                "name": prog["name"],
                "ok": True,
                "mismatches": [],
                "cases_checked": 0,
                "outputs": [],
            }

            r_obj = subprocess.run([str(compiler), str(src), str(obj_path)], capture_output=True, text=True, timeout=60)
            if r_obj.returncode != 0 or not obj_path.is_file():
                raise RuntimeError(
                    f"[{prog['name']}] .o compile failed rc={r_obj.returncode}: {r_obj.stderr.strip()}"
                )
            r_exe = subprocess.run([str(compiler), str(src), str(exe_path)], capture_output=True, text=True, timeout=60)
            if r_exe.returncode != 0 or not exe_path.is_file():
                raise RuntimeError(
                    f"[{prog['name']}] exe compile failed rc={r_exe.returncode}: {r_exe.stderr.strip()}"
                )

            native = subprocess.run([str(exe_path)], capture_output=True, timeout=30)
            expected_exit = prog["main_exit"] & 0xFF
            if native.returncode != expected_exit:
                report["ok"] = False
                report["mismatches"].append(
                    {"kind": "native_exit", "expected": expected_exit, "actual": native.returncode}
                )

            obj_bytes = obj_path.read_bytes()
            crate = lift_elf64_to_mom(obj_bytes, module_name=prog["name"])
            report["obj_bytes"] = len(obj_bytes)
            report["text_bytes"] = _elf_text_size(obj_bytes)

            total_steps = 0
            lifted_microops = 0
            for fn_name, (kind, cases) in prog["functions"].items():
                target_fn = None
                for mod in crate.modules:
                    for fn in mod.functions:
                        if fn.name == fn_name:
                            target_fn = fn
                            break
                if target_fn is None:
                    raise RuntimeError(
                        f"[{prog['name']}] function {fn_name!r} not found in lifted MOM"
                    )
                lifted_microops += len(target_fn.microops)
                for args, expected in cases:
                    interp = MicroopInterpreter()
                    try:
                        raw = interp.run(crate, fn_name, list(args))
                    except Exception as exc:  # pragma: no cover - failure reporting path
                        report["ok"] = False
                        report["mismatches"].append(
                            {"fn": fn_name, "args": args, "expected": expected, "error": str(exc)}
                        )
                        report["outputs"].append(
                            {"fn": fn_name, "args": list(args), "kind": kind, "error": str(exc)}
                        )
                        continue
                    total_steps += interp._steps
                    got = _normalize(kind, raw)
                    exp = _normalize(kind, expected)
                    report["cases_checked"] += 1
                    report["outputs"].append(
                        {"fn": fn_name, "args": list(args), "kind": kind, "value": got}
                    )
                    if got != exp:
                        report["ok"] = False
                        report["mismatches"].append(
                            {"fn": fn_name, "args": args, "expected": exp, "actual": got}
                        )
                    if fn_name == "main" and not args:
                        # Direct native-executable vs lifted-MOM check (Linux exit status low 8 bits).
                        lifted_exit = _u32(raw) & 0xFF if kind in ("i32", "u32") else raw & 0xFF
                        if lifted_exit != native.returncode:
                            report["ok"] = False
                            report["mismatches"].append(
                                {
                                    "kind": "native_vs_lifted_main",
                                    "expected": native.returncode,
                                    "actual": lifted_exit,
                                }
                            )

            report["lifted_microops"] = lifted_microops
            report["total_dynamic_steps"] = total_steps
            report["native_exit"] = native.returncode
            if not report["ok"]:
                all_ok = False
            reports.append(report)
    return reports, all_ok


def _output_key(program: str, entry: Dict[str, Any]) -> Tuple[Any, ...]:
    value = entry["value"] if "value" in entry else ("ERROR", entry.get("error"))
    return (program, entry["fn"], tuple(entry["args"]), entry["kind"])


def compare_suite_outputs(
    baseline_reports: List[Dict[str, Any]],
    opt_reports: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Return output differences between two closed-loop suite runs."""
    base: Dict[Tuple[Any, ...], Any] = {}
    opt: Dict[Tuple[Any, ...], Any] = {}
    for r in baseline_reports:
        for entry in r["outputs"]:
            base[_output_key(r["name"], entry)] = entry.get("value", ("ERROR", entry.get("error")))
    for r in opt_reports:
        for entry in r["outputs"]:
            opt[_output_key(r["name"], entry)] = entry.get("value", ("ERROR", entry.get("error")))
    diffs: List[Dict[str, Any]] = []
    for key in sorted(set(base) | set(opt), key=repr):
        if key not in base:
            diffs.append({"key": key, "baseline": "<missing>", "opt": opt[key]})
        elif key not in opt:
            diffs.append({"key": key, "baseline": base[key], "opt": "<missing>"})
        elif base[key] != opt[key]:
            diffs.append({"key": key, "baseline": base[key], "opt": opt[key]})
    return diffs


def _print_compare_table(
    baseline_reports: List[Dict[str, Any]],
    opt_reports: List[Dict[str, Any]],
    diffs: List[Dict[str, Any]],
) -> None:
    diff_programs = {d["key"][0] for d in diffs}
    header = (
        f"{'program':<12} {'cases':>5}  {'text(B) base->opt (Δ)':<26} "
        f"{'microops base->opt (Δ)':<26} {'steps base->opt (Δ)':<28} status"
    )
    print(header)
    print("-" * len(header))
    tot_cases = tot_bt = tot_ot = tot_bm = tot_om = tot_bs = tot_os = 0
    opt_by_name = {r["name"]: r for r in opt_reports}
    for br in baseline_reports:
        orr = opt_by_name.get(br["name"])
        if orr is None:
            print(f"{br['name']:<12} {br['cases_checked']:>5}  (missing in opt run)")
            continue
        status = "IDENTICAL"
        if not br["ok"] or not orr["ok"]:
            status = "FAIL"
        if br["name"] in diff_programs:
            status = "DIFF"
        print(
            f"{br['name']:<12} {br['cases_checked']:>5}  "
            f"{br['text_bytes']:>5} -> {orr['text_bytes']:<5} ({orr['text_bytes'] - br['text_bytes']:+d})       "
            f"{br['lifted_microops']:>4} -> {orr['lifted_microops']:<4} ({orr['lifted_microops'] - br['lifted_microops']:+d})       "
            f"{br['total_dynamic_steps']:>6} -> {orr['total_dynamic_steps']:<6} ({orr['total_dynamic_steps'] - br['total_dynamic_steps']:+d})      "
            f"{status}"
        )
        tot_cases += br["cases_checked"]
        tot_bt += br["text_bytes"]
        tot_ot += orr["text_bytes"]
        tot_bm += br["lifted_microops"]
        tot_om += orr["lifted_microops"]
        tot_bs += br["total_dynamic_steps"]
        tot_os += orr["total_dynamic_steps"]
    print("-" * len(header))
    total_status = "IDENTICAL" if not diffs else "DIFF"
    print(
        f"{'TOTAL':<12} {tot_cases:>5}  "
        f"{tot_bt:>5} -> {tot_ot:<5} ({tot_ot - tot_bt:+d})       "
        f"{tot_bm:>4} -> {tot_om:<4} ({tot_om - tot_bm:+d})       "
        f"{tot_bs:>6} -> {tot_os:<6} ({tot_os - tot_bs:+d})      "
        f"{total_status}"
    )


class OptClosedLoopTests(unittest.TestCase):
    def test_compare_suite_outputs_detects_mismatch(self) -> None:
        base = [{"name": "p", "outputs": [
            {"fn": "f", "args": [1], "kind": "i64", "value": 7},
            {"fn": "g", "args": [], "kind": "i32", "value": 3},
        ]}]
        same = [{"name": "p", "outputs": [
            {"fn": "f", "args": [1], "kind": "i64", "value": 7},
            {"fn": "g", "args": [], "kind": "i32", "value": 3},
        ]}]
        self.assertEqual(compare_suite_outputs(base, same), [])
        changed = [{"name": "p", "outputs": [
            {"fn": "f", "args": [1], "kind": "i64", "value": 8},
            {"fn": "g", "args": [], "kind": "i32", "value": 3},
        ]}]
        diffs = compare_suite_outputs(base, changed)
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0]["baseline"], 7)
        self.assertEqual(diffs[0]["opt"], 8)

    def test_multi_case_closed_loop_against_active_seed(self) -> None:
        compiler = _select_compiler()
        self.assertTrue(compiler.is_file(), f"compiler not found: {compiler}")
        reports, all_ok = run_closed_loop_suite(compiler)
        lines = []
        for r in reports:
            status = "PASS" if r["ok"] else "FAIL"
            lines.append(
                f"  [{status}] {r['name']}: cases={r['cases_checked']} "
                f"text={r['text_bytes']}B microops={r['lifted_microops']} "
                f"steps={r['total_dynamic_steps']} native_exit={r['native_exit']}"
            )
            for mm in r["mismatches"]:
                lines.append(f"    MISMATCH {mm}")
        print(f"OPT closed-loop suite compiler={compiler}")
        print("\n".join(lines))
        self.assertTrue(all_ok, "closed-loop mismatches:\n" + "\n".join(lines))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler", type=Path, default=None, help="Compiler path for a single-suite run")
    parser.add_argument(
        "--compare",
        nargs=2,
        metavar=("BASELINE", "OPT"),
        type=Path,
        default=None,
        help="Run the 5-suite suite against BASELINE and OPT, assert identical outputs, print before/after table",
    )
    args = parser.parse_args(argv)

    if args.compare is not None:
        baseline, opt = args.compare
        for label, path in (("baseline", baseline), ("opt", opt)):
            if not path.is_file():
                print(f"ERROR: {label} compiler not found: {path}", file=sys.stderr)
                return 2
        base_reports, base_ok = run_closed_loop_suite(baseline)
        opt_reports, opt_ok = run_closed_loop_suite(opt)
        diffs = compare_suite_outputs(base_reports, opt_reports)
        print("OPT closed-loop COMPARE")
        print(f"  baseline = {baseline}")
        print(f"  opt      = {opt}")
        _print_compare_table(base_reports, opt_reports, diffs)
        for r in base_reports + opt_reports:
            for mm in r["mismatches"]:
                print(f"  MISMATCH [{r['name']}] {mm}", file=sys.stderr)
        for d in diffs:
            print(f"  OUTPUT DIFF {d}", file=sys.stderr)
        if not base_ok or not opt_ok:
            print("COMPARE FAIL: one or both suite runs had mismatches", file=sys.stderr)
            return 1
        if diffs:
            print(f"COMPARE FAIL: {len(diffs)} output difference(s) across baseline/opt", file=sys.stderr)
            return 1
        total_cases = sum(r["cases_checked"] for r in base_reports)
        print(f"COMPARE PASS: outputs identical across all {total_cases} cases")
        return 0

    compiler = args.compiler if args.compiler is not None else _select_compiler()
    if not compiler.is_file():
        print(f"ERROR: compiler not found: {compiler}", file=sys.stderr)
        return 2
    reports, all_ok = run_closed_loop_suite(compiler)
    print(f"OPT closed-loop suite compiler={compiler}")
    for r in reports:
        status = "PASS" if r["ok"] else "FAIL"
        print(
            f"  [{status}] {r['name']}: cases={r['cases_checked']} "
            f"text={r['text_bytes']}B microops={r['lifted_microops']} "
            f"steps={r['total_dynamic_steps']} native_exit={r['native_exit']}"
        )
        for mm in r["mismatches"]:
            print(f"    MISMATCH {mm}", file=sys.stderr)
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
