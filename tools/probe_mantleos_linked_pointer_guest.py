#!/usr/bin/env python3
"""Opt-in QEMU guest probe for a linked ELF64 static pointer."""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64

SOURCE = """#include <stdint.h>
static volatile int64_t values[2] = {10, 17};
static volatile int64_t * volatile chosen = &values[1];
int64_t linked_mix(int64_t delta) {
    int64_t before = *chosen;
    *chosen = before + delta;
    return before + *chosen;
}
"""
LINKER_SCRIPT = """ENTRY(linked_mix)
PHDRS {
    code PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x04000000;
    .text : { *(.text .text.*) } :code
    . = 0x04100000;
    .data : { *(.data .data.*) *(.rodata .rodata.*) } :data
    .bss : { *(.bss .bss.*) *(COMMON) } :data
    /DISCARD/ : { *(.eh_frame*) *(.note*) *(.comment*) }
}
"""
CASES = (0, 25, -20, 100)
DATA_BASE = 0x04100000


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_linked_elf(out: Path) -> Path:
    source, script = out / "fixture.c", out / "fixture.ld"
    source.write_text(SOURCE, encoding="utf-8")
    script.write_text(LINKER_SCRIPT, encoding="utf-8")
    obj, binary = out / "fixture.o", out / "input.elf"
    subprocess.run(["gcc", "-O2", "-fno-pic", "-fno-pie", "-fno-stack-protector",
                    "-fno-asynchronous-unwind-tables", "-c", str(source), "-o", str(obj)],
                   check=True, capture_output=True, timeout=30)
    subprocess.run(["ld", "-T", str(script), "-o", str(binary), str(obj)],
                   check=True, capture_output=True, timeout=30)
    return binary


def check_linked_input(binary: Path) -> tuple[int, int]:
    data = binary.read_bytes()
    image = parse_elf64(data)
    if image.e_type != 2:
        raise ValueError("input must be a linked ELF64 ET_EXEC")
    entry = struct.unpack_from("<Q", data, 24)[0]
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    loads = [struct.unpack_from("<IIQQQQQQ", data, phoff + 56 * i)
             for i in range(phnum)]
    code = any(t == 1 and flags == 5 and va <= entry < va + memsz
               for t, flags, _, va, _, _, memsz, _ in loads)
    writable = any(t == 1 and flags == 6 and va == DATA_BASE and filesz >= 8
                   for t, flags, _, va, _, filesz, _, _ in loads)
    sec = next((s for s in image.sections if s.name == ".data"), None)
    symbol = next((s for s in image.symbols if s.name == "linked_mix"), None)
    if (not code or not writable or sec is None or sec.sh_addr != DATA_BASE
            or symbol is None or symbol.st_value != entry):
        raise ValueError("linked ELF entry or fixed writable data layout is missing")
    symbols = {s.name: s for s in image.symbols}
    if "chosen" not in symbols or "values" not in symbols:
        raise ValueError("linked ELF lacks pointer or array symbols")
    pointer, values = symbols["chosen"].st_value, symbols["values"].st_value
    if not (DATA_BASE <= pointer <= DATA_BASE + sec.sh_size - 8
            and DATA_BASE <= values <= DATA_BASE + sec.sh_size - 16):
        raise ValueError("pointer and array must reside in fixed writable data")
    pointer_off, values_off = pointer - DATA_BASE, values - DATA_BASE
    if (struct.unpack_from("<Q", sec.data, pointer_off)[0] != values + 8
            or struct.unpack_from("<qq", sec.data, values_off) != (10, 17)):
        raise ValueError("linked pointer or array initializer is incorrect")
    return pointer, values


def check_guest_data(path: Path, pointer: int, values: int) -> None:
    data = path.read_bytes()
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    for i in range(phnum):
        typ, flags, offset, va, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + 56 * i
        )
        if (typ == 1 and va == DATA_BASE and flags == 6 and filesz >= 8
                and memsz >= filesz):
            p_off, v_off = offset + pointer - DATA_BASE, offset + values - DATA_BASE
            if (p_off + 8 <= offset + filesz and v_off + 16 <= offset + filesz
                    and struct.unpack_from("<Q", data, p_off)[0] == values + 8
                    and struct.unpack_from("<qq", data, v_off) == (10, 17)):
                return
    raise ValueError("missing linked pointer or array in guest writable load")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os-root", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "cases": []}
    try:
        report["kernel_sha256"] = digest(args.kernel)
        binary = build_linked_elf(out)
        pointer, values = check_linked_input(binary)
        report["pointer_address"], report["array_address"] = pointer, values
        for delta in CASES:
            expected = 34 + delta
            expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
            run = out / f"elf64-{len(report['cases'])}"
            command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                       "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                       "--input-binary", str(binary), "--input-entry", "linked_mix",
                       f"--input-arg={delta}",
                       "--input-data-base", hex(DATA_BASE), "--expect-exit", str(expected & 0xffffffff),
                       "--expect-output-hex", expected_hex, "--out", str(run)]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
            case = {"format": "elf64-et-exec", "args": [delta], "expected": expected,
                    "input_sha256": digest(binary), "command": command, "exit": proc.returncode}
            report["cases"].append(case)
            if proc.returncode:
                raise ValueError(f"guest gate failed for ET_EXEC {delta}: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
            guest = json.loads((run / "report.json").read_text())
            artifact = run / "dropped-in.elf"
            check_guest_data(artifact, pointer, values)
            if not (guest["passed"] and guest["shell_challenge_ok"] and guest["kernel_resumed"]
                    and guest["entry_ok"] and guest["faults"] == 0
                    and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["observed_exit"] == expected & 0xffffffff
                    and guest["output_observed"] and guest["expected_output_hex"] == expected_hex
                    and guest["dropin"]["input_sha256"] == digest(binary)
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side")):
                raise ValueError(f"guest report or artifact mismatch for ET_EXEC {delta}")
            case["artifact_sha256"] = guest["artifact_sha256"]
            case["report"] = str(run / "report.json")
        report["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, struct.error) as exc:
        report["error"] = str(exc)
    finally:
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed": report["passed"], "report": str(out / "probe-report.json"),
                      "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
