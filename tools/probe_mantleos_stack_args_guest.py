#!/usr/bin/env python3
"""Opt-in guest probe for SysV and Win64 integer stack arguments."""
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
int64_t stack_mix(volatile int64_t a, volatile int64_t b,
                  volatile int64_t c, volatile int64_t d,
                  int64_t e, int64_t f, int64_t g, int64_t h) {
    return a + 2*b + 3*c + 4*d + 5*e + 6*f + 7*g + 8*h;
}
"""
CASES = ((1, 2, 3, 4, 5, 6, 7, 8), (-3, 5, -7, 11, -13, 17, 19, 23))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_abi_instructions(binary: Path, fmt: str, out: Path) -> None:
    """Require actual stack accesses in the compiler output before guest runs."""
    dis = subprocess.run(["objdump", "-d", "-M", "intel", str(binary)], check=True,
                         capture_output=True, text=True, timeout=30).stdout
    (out / f"{fmt}.disassembly.txt").write_text(dis)
    if fmt == "pe32plus":
        for offset, reg in ((8, "rcx"), (16, "rdx"), (24, "r8"), (32, "r9")):
            pattern = rf"\bmov\s+QWORD PTR \[rsp\+0x{offset:x}\],{reg}\b"
            if not re.search(pattern, dis):
                raise ValueError(f"Win64 fixture lacks shadow-slot store at +{offset}")
        offsets = (40, 48, 56, 64)
    else:
        offsets = (8, 16)
    for offset in offsets:
        pattern = rf"\bmov\s+\w+,QWORD PTR \[rsp\+0x{offset:x}\]"
        if not re.search(pattern, dis):
            raise ValueError(f"{fmt} fixture lacks stack argument load at +{offset}")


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
            check_abi_instructions(binary, fmt, out)
            for values in CASES:
                expected = sum((i + 1) * value for i, value in enumerate(values))
                expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
                run = out / f"{fmt}-{len(report['cases'])}"
                command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                           "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                           "--input-binary", str(binary), "--input-entry", "stack_mix",
                           *(f"--input-arg={v}" for v in values), "--expect-exit", str(expected & 0xffffffff),
                           "--expect-output-hex", expected_hex, "--out", str(run)]
                proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
                case = {"format": fmt, "args": values, "expected": expected,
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
