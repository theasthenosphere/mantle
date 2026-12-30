#!/usr/bin/env python3
"""Opt-in guest probe for bounded integer loops and conditional branches."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ubeloer_primitives.self_compiler.mom.tests.test_dropin_runner import _compile_linux_elf_obj
from ubeloer_primitives.self_compiler.mom.tests.test_pe_lifter import _compile_win64_c_to_pe

SOURCE = """#include <stdint.h>
__attribute__((optimize("no-if-conversion","no-if-conversion2")))
uint64_t branch_steps(uint64_t x, uint64_t rounds) {
    for (uint64_t i=0; i<rounds; ++i) {
        if ((x & 3) == 1) x=3*x+1;
        else x >>= 1;
    }
    return x;
}
"""
CASES = ((6, 0), (6, 1), (7, 6), (10, 7))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def oracle(x: int, rounds: int) -> tuple[int, dict]:
    paths = {"match": 0, "other": 0}
    for _ in range(rounds):
        if (x & 3) == 1:
            paths["match"] += 1
            x = (3*x + 1) & ((1 << 64) - 1)
        else:
            paths["other"] += 1
            x >>= 1
    return x, paths


def check_control_flow(binary: Path, fmt: str, out: Path) -> None:
    dis = subprocess.run(["objdump", "-d", "-M", "intel", str(binary)], check=True,
                         capture_output=True, text=True, timeout=30).stdout
    (out / f"{fmt}.disassembly.txt").write_text(dis)
    jumps = re.findall(r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2}\s+)+\s*(j[a-z]+)\s+(?:0x)?([0-9a-f]+)\b",
                       dis, re.MULTILINE)
    backedges = [(src, dst) for src, op, dst in jumps if op != "jmp" and int(dst, 16) < int(src, 16)]
    if (len(backedges) < 2 or not re.search(r"\b(?:test|and)\s+\w+,0x3\b", dis)
            or not re.search(r"\bshr\s", dis)):
        raise ValueError(f"{fmt} fixture lacks the expected bit test, shift or conditional backedges")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os-root", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    (out / "fixture.c").write_text(SOURCE, encoding="utf-8")
    report = {"passed": False, "cases": []}
    try:
        report["kernel_sha256"] = digest(args.kernel)
        tempfile.tempdir = str(out)
        binaries = {"elf64": _compile_linux_elf_obj(SOURCE, "O2"),
                    "pe32plus": _compile_win64_c_to_pe(SOURCE, "O2", pic=True)}
        for fmt, data in binaries.items():
            binary = out / ("input.o" if fmt == "elf64" else "input.dll")
            binary.write_bytes(data)
            check_control_flow(binary, fmt, out)
            for values in CASES:
                expected, paths = oracle(*values)
                expected_hex = expected.to_bytes(8, "little").hex()
                run = out / f"{fmt}-{len(report['cases'])}"
                command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                           "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                           "--input-binary", str(binary), "--input-entry", "branch_steps",
                           *(f"--input-arg={v}" for v in values), "--expect-exit", str(expected & 0xffffffff),
                           "--expect-output-hex", expected_hex, "--out", str(run)]
                proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
                case = {"format": fmt, "args": values, "expected": expected, "paths": paths,
                        "input_sha256": digest(binary), "command": command, "exit": proc.returncode}
                report["cases"].append(case)
                if proc.returncode:
                    raise ValueError(f"guest gate failed: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
                guest = json.loads((run / "report.json").read_text())
                artifact = run / "dropped-in.elf"
                if not (guest["passed"] and guest["shell_challenge_ok"] and guest["kernel_resumed"]
                        and guest["entry_ok"] and guest["faults"] == 0
                        and guest["kernel_sha256"] == report["kernel_sha256"]
                        and guest["observed_exit"] == expected & 0xffffffff
                        and guest["output_observed"] and guest["expected_output_hex"] == expected_hex
                        and guest["dropin"]["input_sha256"] == digest(binary)
                        and guest["artifact_sha256"] == digest(artifact)
                        and guest["sidecar_sha256"] == digest(run / "guest.side")):
                    raise ValueError("guest report or artifact mismatch")
                case["artifact_sha256"] = guest["artifact_sha256"]
                case["report"] = str(run / "report.json")
        report["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
        tempfile.tempdir = None
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed": report["passed"], "report": str(out / "probe-report.json"),
                      "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
