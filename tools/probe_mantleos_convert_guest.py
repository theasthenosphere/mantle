#!/usr/bin/env python3
"""Opt-in QEMU guest probe for scalar binary64 and signed integer conversions."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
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
typedef union { uint64_t bits; double value; } f64_bits;
__attribute__((target("sse2")))
uint64_t signed_to_f64(int64_t n) {
    uint64_t out;
    /* Avoid unrelated PXOR zeroing of the unobserved upper XMM lane. */
    __asm__("cvtsi2sdq %1, %%xmm0; movq %%xmm0, %0"
            : "=r"(out) : "r"(n) : "xmm0");
    return out;
}
__attribute__((target("sse2")))
int64_t f64_to_signed(uint64_t bits) {
    f64_bits in = {.bits = bits};
    return (int64_t)in.value;
}
"""
CASES = (
    ("signed_to_f64", 0), ("signed_to_f64", -1234567890123),
    ("signed_to_f64", 9007199254740991),
    ("f64_to_signed", 3.875), ("f64_to_signed", -13.75),
    ("f64_to_signed", -0.5), ("f64_to_signed", 1099511627776.5),
)

def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_conversions(binary: Path, fmt: str, out: Path) -> None:
    dis = subprocess.run(["objdump", "-d", "-M", "intel", str(binary)], check=True,
                         capture_output=True, text=True, timeout=30).stdout
    (out / f"{fmt}.disassembly.txt").write_text(dis)
    if not all(re.search(r"\b" + op + r"\s", dis) for op in ("cvtsi2sd", "cvttsd2si", "movq")):
        raise ValueError(f"{fmt} fixture lacks scalar conversion or bit moves")


def bits(value: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def conversion(entry: str, value: int | float) -> tuple[int, int]:
    if entry == "signed_to_f64":
        return int(value), bits(float(value))
    return bits(float(value)), int(value) & ((1 << 64) - 1)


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
        # The existing GCC fixture helpers package the Win64 ABI as PE32+.
        # Keep their temporary compiler files inside the requested workspace.
        tempfile.tempdir = str(out)
        binaries = {
            "elf64": _compile_linux_elf_obj(SOURCE, "O2"),
            "pe32plus": _compile_win64_c_to_pe(SOURCE, "O2", pic=True),
        }
        for fmt, data in binaries.items():
            binary = out / ("input.o" if fmt == "elf64" else "input.dll")
            binary.write_bytes(data)
            check_conversions(binary, fmt, out)
            for entry, value in CASES:
                argument, expected = conversion(entry, value)
                expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
                run = out / f"{fmt}-{len(report['cases'])}"
                command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                           "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                           "--input-binary", str(binary), "--input-entry", entry,
                           f"--input-arg={argument}",
                           "--expect-exit", str(expected & 0xffffffff),
                           "--expect-output-hex", expected_hex, "--out", str(run)]
                proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
                case = {"format": fmt, "entry": entry, "value": value, "argument_bits": argument, "expected": expected,
                        "input_sha256": digest(binary), "command": command, "exit": proc.returncode}
                report["cases"].append(case)
                if proc.returncode:
                    raise ValueError(f"guest gate failed for {fmt} {entry} {value}: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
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
                    raise ValueError(f"guest report or artifact mismatch for {fmt} {entry} {value}")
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
