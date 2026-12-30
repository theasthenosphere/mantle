#!/usr/bin/env python3
"""Opt-in QEMU guest probe for zero-initialized BSS data."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ubeloer_primitives.self_compiler.mom.tests.test_dropin_runner import _compile_linux_elf_obj
from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64
from ubeloer_primitives.self_compiler.mom.pe_lifter import build_minimal_pe32plus, parse_pe32plus

SOURCE = """#include <stdint.h>
static volatile int64_t zero_cell;
int64_t bss_roundtrip(int64_t delta) {
    int64_t before = zero_cell;
    zero_cell = before + delta;
    return before + zero_cell;
}
"""
CASES = (0, 42, -17, 0x100000001)
DATA_BASE = 0x04100000


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_pe_bss() -> bytes:
    # Win64 RCX holds delta. Read BSS, add delta in memory, then read it again.
    code = bytearray.fromhex("48 8b 05 00 00 00 00 48 01 0d 00 00 00 00 "
                             "48 03 05 00 00 00 00 c3")
    options = {"exports": {"bss_roundtrip": 0}, "bss_size": 8}
    initial = parse_pe32plus(build_minimal_pe32plus(bytes(code), **options))
    text_rva = next(s.virtual_address for s in initial.sections if s.name == ".text")
    bss_rva = next(s.virtual_address for s in initial.sections if s.name == ".bss")
    for disp_offset, next_offset in ((3, 7), (10, 14), (17, 21)):
        struct.pack_into("<i", code, disp_offset, bss_rva - (text_rva + next_offset))
    return build_minimal_pe32plus(bytes(code), **options)


def check_bss_input(binary: Path, fmt: str) -> None:
    data = binary.read_bytes()
    if fmt == "elf64":
        image = parse_elf64(data)
        sec = next((s for s in image.sections if s.name == ".bss"), None)
        if sec is None or sec.sh_type != 8 or sec.sh_size < 8:
            raise ValueError("ELF fixture lacks NOBITS .bss")
    else:
        image = parse_pe32plus(data)
        sec = next((s for s in image.sections if s.name == ".bss"), None)
        if sec is None or sec.raw_size != 0 or sec.mapped_size < 8:
            raise ValueError("PE fixture lacks uninitialized .bss")


def check_zero_load(path: Path) -> None:
    data = path.read_bytes()
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    for i in range(phnum):
        typ, flags, offset, va, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + 56 * i
        )
        if (typ == 1 and va == DATA_BASE and flags == 6 and filesz >= 8
                and memsz >= filesz and data[offset:offset + 8] == bytes(8)):
            return
    raise ValueError("missing zero-filled writable load at the requested guest base")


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
        # Keep the ELF compiler's temporary files inside the requested workspace.
        tempfile.tempdir = str(out)
        binaries = {
            "elf64": _compile_linux_elf_obj(SOURCE, "O2"),
            "pe32plus": build_pe_bss(),
        }
        for fmt, data in binaries.items():
            binary = out / ("input.o" if fmt == "elf64" else "input.dll")
            binary.write_bytes(data)
            check_bss_input(binary, fmt)
            for delta in CASES:
                expected = delta
                expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
                run = out / f"{fmt}-{len(report['cases'])}"
                command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                           "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                           "--input-binary", str(binary), "--input-entry", "bss_roundtrip",
                           f"--input-arg={delta}",
                           "--input-data-base", hex(DATA_BASE), "--expect-exit", str(expected & 0xffffffff),
                           "--expect-output-hex", expected_hex, "--out", str(run)]
                proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
                case = {"format": fmt, "args": [delta], "expected": expected,
                        "input_sha256": digest(binary), "command": command, "exit": proc.returncode}
                report["cases"].append(case)
                if proc.returncode:
                    raise ValueError(f"guest gate failed for {fmt} {delta}: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
                guest = json.loads((run / "report.json").read_text())
                artifact = run / "dropped-in.elf"
                check_zero_load(artifact)
                if not (guest["passed"] and guest["shell_challenge_ok"] and guest["kernel_resumed"]
                        and guest["entry_ok"] and guest["faults"] == 0
                        and guest["kernel_sha256"] == report["kernel_sha256"]
                        and guest["observed_exit"] == expected & 0xffffffff
                        and guest["output_observed"] and guest["expected_output_hex"] == expected_hex
                        and guest["dropin"]["input_sha256"] == digest(binary)
                        and guest["artifact_sha256"] == digest(artifact)
                        and guest["sidecar_sha256"] == digest(run / "guest.side")):
                    raise ValueError(f"guest report or artifact mismatch for {fmt} {delta}")
                case["artifact_sha256"] = guest["artifact_sha256"]
                case["report"] = str(run / "report.json")
        report["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, struct.error) as exc:
        report["error"] = str(exc)
    finally:
        tempfile.tempdir = None
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed": report["passed"], "report": str(out / "probe-report.json"),
                      "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
