#!/usr/bin/env python3
"""Opt-in guest probe for direct calls and live values across calls."""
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
static __attribute__((noinline,noclone)) int64_t step(int64_t x, int64_t y) {
    return (3*x) ^ (y+17);
}
int64_t call_mix(int64_t a, int64_t b, int64_t c, int64_t d) {
    int64_t first = step(a, b);
    int64_t second = step(b, c);
    return first + 2*second + 5*c + d;
}
"""
CASES = ((3, 7, 11, 13), (19, -4, 6, 9))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_calls(binary: Path, fmt: str, out: Path) -> None:
    dis = subprocess.run(["objdump", "-d", "-M", "intel", str(binary)], check=True,
                         capture_output=True, text=True, timeout=30).stdout
    (out / f"{fmt}.disassembly.txt").write_text(dis)
    calls = re.findall(r"\bcall\s+(?:0x)?([0-9a-f]+)\s", dis)
    if len(calls) != 2 or calls[0] != calls[1]:
        raise ValueError(f"{fmt} fixture must call the same helper twice directly")
    if fmt == "pe32plus" and not re.search(r"\bsub\s+rsp,0x28\b", dis):
        raise ValueError("Win64 fixture lacks the expected caller shadow frame")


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
            check_calls(binary, fmt, out)
            for values in CASES:
                a, b, c, d = values
                expected = ((3*a) ^ (b+17)) + 2*((3*b) ^ (c+17)) + 5*c + d
                expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
                run = out / f"{fmt}-{len(report['cases'])}"
                command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                           "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                           "--input-binary", str(binary), "--input-entry", "call_mix",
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
