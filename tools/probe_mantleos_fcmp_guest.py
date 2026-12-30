#!/usr/bin/env python3
"""Opt-in QEMU guest probe for finite scalar binary64 comparisons."""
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
int64_t compare_f64(uint64_t a, uint64_t b) {
    f64_bits x = {.bits = a}, y = {.bits = b};
    unsigned char gt, lt;
    /* UCOMISD gives the same ordering as C for these finite inputs. */
    __asm__("ucomisd %3,%2; seta %0; setb %1"
            : "=q"(gt), "=q"(lt) : "x"(x.value), "x"(y.value) : "cc");
    return (int64_t)gt - (int64_t)lt;
}
"""
CASES = ((1.5, 2.25), (2.25, 1.5), (-3.5, -2.0),
         (-2.0, -3.5), (4.0, 4.0), (-0.0, 0.0))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_comparison(binary: Path, fmt: str, out: Path) -> None:
    dis = subprocess.run(["objdump", "-d", "-M", "intel", str(binary)], check=True,
                         capture_output=True, text=True, timeout=30).stdout
    (out / f"{fmt}.disassembly.txt").write_text(dis)
    if not all(re.search(r"\b" + op + r"\s", dis) for op in ("ucomisd", "seta", "setb")):
        raise ValueError(f"{fmt} fixture lacks scalar comparison and condition flags")


def bits(value: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", value))[0]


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
            check_comparison(binary, fmt, out)
            for a, b in CASES:
                args_bits = tuple(bits(v) for v in (a, b))
                expected = ((a > b) - (a < b)) & ((1 << 64) - 1)
                expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
                run = out / f"{fmt}-{len(report['cases'])}"
                command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                           "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                           "--input-binary", str(binary), "--input-entry", "compare_f64",
                           *(f"--input-arg={v}" for v in args_bits),
                           "--expect-exit", str(expected & 0xffffffff),
                           "--expect-output-hex", expected_hex, "--out", str(run)]
                proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
                case = {"format": fmt, "args": [a, b], "argument_bits": args_bits, "expected": expected,
                        "input_sha256": digest(binary), "command": command, "exit": proc.returncode}
                report["cases"].append(case)
                if proc.returncode:
                    raise ValueError(f"guest gate failed for {fmt} {a},{b}: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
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
                    raise ValueError(f"guest report or artifact mismatch for {fmt} {a},{b}")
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
