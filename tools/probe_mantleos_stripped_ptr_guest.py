#!/usr/bin/env python3
"""Opt-in QEMU guest probe for a stripped PIE with a relative data pointer."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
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
__attribute__((noinline, noclone))
static int64_t step(int64_t delta) {
    *chosen += delta;
    return *chosen;
}
int64_t linked_mix(int64_t delta) {
    int64_t first = step(delta);
    int64_t second = step(delta + 1);
    return first + second;
}
"""
CASES = (0, 25, -20, 100)
DATA_BASE = 0x04100000


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_stripped_pie(out: Path) -> Path:
    source, original, binary = out / "fixture.c", out / "unstripped.elf", out / "input.elf"
    source.write_text(SOURCE, encoding="utf-8")
    subprocess.run(["gcc", "-O2", "-fPIE", "-nostdlib", "-static-pie",
                    "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
                    "-fno-optimize-sibling-calls", "-Wl,-e,linked_mix",
                    str(source), "-o", str(original)],
                   check=True, capture_output=True, timeout=30)
    subprocess.run(["strip", "--strip-all", "-o", str(binary), str(original)],
                   check=True, capture_output=True, timeout=30)
    return binary


def mapped_offset(image, address: int) -> int:
    # Match the documented synthetic data layout for linked ET_DYN sections.
    offset = 0
    for sec in image.sections:
        if (sec.index == 0 or not sec.sh_size or not sec.sh_flags & 2
                or sec.sh_flags & 4 or sec.sh_type not in (1, 8)
                or sec.name.startswith((".note", ".eh_frame", ".gcc_except_table", ".tdata", ".tbss"))):
            continue
        offset = (offset + 15) & ~15
        if sec.sh_addr <= address < sec.sh_addr + sec.sh_size:
            return offset + address - sec.sh_addr
        offset += sec.sh_size
    raise ValueError(f"address 0x{address:x} is outside mapped data")


def check_pie_input(binary: Path) -> tuple[int, int]:
    data = binary.read_bytes()
    image = parse_elf64(data)
    if image.e_type != 3:
        raise ValueError("input must be an ELF64 ET_DYN static PIE")
    phoff, phnum = struct.unpack_from("<Q", data, 32)[0], struct.unpack_from("<H", data, 56)[0]
    if any(struct.unpack_from("<I", data, phoff + 56 * i)[0] == 3 for i in range(phnum)):
        raise ValueError("static PIE must not require a dynamic interpreter")
    symbols = {s.name: s for s in image.symbols}
    if not all(name in symbols for name in ("chosen", "values", "linked_mix")):
        raise ValueError("static PIE lacks expected symbols")
    if image.e_entry != symbols["linked_mix"].st_value:
        raise ValueError("static PIE entry does not name the selected function")
    pointer, values = symbols["chosen"].st_value, symbols["values"].st_value
    pointer_sec = image.sections[symbols["chosen"].st_shndx]
    values_sec = image.sections[symbols["values"].st_shndx]
    if (struct.unpack_from("<Q", pointer_sec.data, pointer - pointer_sec.sh_addr)[0] != values + 8
            or struct.unpack_from("<qq", values_sec.data, values - values_sec.sh_addr) != (10, 17)):
        raise ValueError("static PIE pointer or array initializer is incorrect")
    rela = image.sections_by_name.get(".rela.dyn")
    if rela is None or len(rela.data) % 24:
        raise ValueError("static PIE lacks a valid dynamic relocation table")
    relocations = list(struct.iter_unpack("<QQq", rela.data))
    if (pointer, 8, values + 8) not in relocations or len(relocations) != 1:
        raise ValueError("static PIE lacks the expected R_X86_64_RELATIVE pointer")
    return mapped_offset(image, pointer), mapped_offset(image, values)


def check_stripped_input(binary: Path, out: Path) -> tuple[int, int]:
    raw = binary.read_bytes()
    image = parse_elf64(raw)
    original = parse_elf64((out / "unstripped.elf").read_bytes())
    if image.e_type != 3 or image.sections_by_name.get(".symtab") is not None or image.symbols:
        raise ValueError("input must be a stripped ELF64 ET_DYN")
    phoff, phnum = struct.unpack_from("<Q", raw, 32)[0], struct.unpack_from("<H", raw, 56)[0]
    if any(struct.unpack_from("<I", raw, phoff + 56 * i)[0] == 3 for i in range(phnum)):
        raise ValueError("stripped PIE must not require a dynamic interpreter")
    if (image.e_entry != original.e_entry
            or image.sections_by_name[".text"].data != original.sections_by_name[".text"].data
            or image.sections_by_name[".data"].data != original.sections_by_name[".data"].data
            or image.sections_by_name[".rela.dyn"].data != original.sections_by_name[".rela.dyn"].data):
        raise ValueError("stripping changed code, entry or relative relocations")
    offsets = check_pie_input(out / "unstripped.elf")
    symbols = {s.name: s for s in original.symbols}
    if "step" not in symbols:
        raise ValueError("unstripped input lacks the helper")
    dis = subprocess.run(["objdump", "-d", "-M", "intel", str(binary)], check=True,
                         capture_output=True, text=True, timeout=30).stdout
    (out / "input.disassembly.txt").write_text(dis, encoding="utf-8")
    calls = re.findall(r"\bcall\s+(?:0x)?([0-9a-f]+)\b", dis)
    if len(calls) != 2 or any(int(addr, 16) != symbols["step"].st_value for addr in calls):
        raise ValueError("stripped entry must directly call the helper twice")
    return offsets


def check_guest_data(path: Path, pointer_off: int, values_off: int) -> None:
    data = path.read_bytes()
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    for i in range(phnum):
        typ, flags, offset, va, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + 56 * i
        )
        if (typ == 1 and va == DATA_BASE and flags == 6 and memsz >= filesz
                and pointer_off + 8 <= filesz and values_off + 16 <= filesz
                and struct.unpack_from("<Q", data, offset + pointer_off)[0] == DATA_BASE + values_off + 8
                and struct.unpack_from("<qq", data, offset + values_off) == (10, 17)):
            return
    raise ValueError("missing rebased pointer or array in guest writable load")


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
        binary = build_stripped_pie(out)
        report["unstripped_sha256"] = digest(out / "unstripped.elf")
        pointer_off, values_off = check_stripped_input(binary, out)
        report["pointer_offset"], report["array_offset"] = pointer_off, values_off
        for delta in CASES:
            expected = 35 + 3 * delta
            expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
            run = out / f"elf64-{len(report['cases'])}"
            command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                       "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                       "--input-binary", str(binary), "--input-entry", "_start",
                       f"--input-arg={delta}",
                       "--input-data-base", hex(DATA_BASE), "--expect-exit", str(expected & 0xffffffff),
                       "--expect-output-hex", expected_hex, "--out", str(run)]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
            case = {"format": "elf64-stripped-static-pie", "args": [delta], "expected": expected,
                    "input_sha256": digest(binary), "command": command, "exit": proc.returncode}
            report["cases"].append(case)
            if proc.returncode:
                raise ValueError(f"guest gate failed for ET_DYN {delta}: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
            guest = json.loads((run / "report.json").read_text())
            artifact = run / "dropped-in.elf"
            check_guest_data(artifact, pointer_off, values_off)
            if not (guest["passed"] and guest["shell_challenge_ok"] and guest["kernel_resumed"]
                    and guest["entry_ok"] and guest["faults"] == 0
                    and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["observed_exit"] == expected & 0xffffffff
                    and guest["output_observed"] and guest["expected_output_hex"] == expected_hex
                    and guest["dropin"]["input_sha256"] == digest(binary)
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side")):
                raise ValueError(f"guest report or artifact mismatch for ET_DYN {delta}")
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
