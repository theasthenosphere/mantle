#!/usr/bin/env python3
"""Opt-in QEMU guest probe for stripped ELF switch dispatch."""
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
int64_t os_dispatch(int64_t op, int64_t a, int64_t b) {
    switch (op) {
    case 0: return a + b;
    case 1: return a - b;
    case 2: return a * b;
    case 3: return a ^ b;
    case 4: return a | b;
    case 5: return (a << 1) + b;
    case 6: return (a >> 1) - b;
    case 7: return a + b + 7;
    default: return -1;
    }
}
"""
CASES = tuple((op, 12, 5) for op in range(-1, 9))


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_static_pie(out: Path) -> Path:
    source, original, binary = out / "fixture.c", out / "unstripped.elf", out / "input.elf"
    source.write_text(SOURCE, encoding="utf-8")
    subprocess.run(["clang", "-O2", "-fPIC", "-nostdlib", "-static-pie",
                    "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
                    "-Wl,-e,os_dispatch", str(source), "-o", str(original)],
                   check=True, capture_output=True, timeout=30)
    subprocess.run(["strip", "--strip-all", "-o", str(binary), str(original)],
                   check=True, capture_output=True, timeout=30)
    return binary


def check_switch_input(binary: Path, out: Path) -> None:
    data = binary.read_bytes()
    image = parse_elf64(data)
    if image.e_type != 3:
        raise ValueError("input must be an ELF64 ET_DYN static PIE")
    phoff, phnum = struct.unpack_from("<Q", data, 32)[0], struct.unpack_from("<H", data, 56)[0]
    if any(struct.unpack_from("<I", data, phoff + 56 * i)[0] == 3 for i in range(phnum)):
        raise ValueError("static PIE must not require a dynamic interpreter")
    entry = next((s for s in image.symbols if s.name == "os_dispatch"), None)
    table = image.sections_by_name.get(".rodata")
    if entry is None or image.e_entry != entry.st_value or table is None:
        raise ValueError("static PIE lacks the entry or read-only table section")
    if table.sh_flags & 1 or not table.sh_flags & 2 or table.sh_size < 32:
        raise ValueError("switch table section must be allocated and read-only")
    dis = subprocess.run(["objdump", "-d", "-M", "intel", str(binary)], check=True,
                         capture_output=True, text=True, timeout=30).stdout
    (out / "input.disassembly.txt").write_text(dis, encoding="utf-8")
    table_ref = re.search(r"\blea\s+[^\n]*\[rip[^\n]*#\s*([0-9a-f]+)", dis)
    if not (re.search(r"\bmovsxd\s", dis) and re.search(r"\bjmp\s+r[a-z0-9]+\b", dis)
            and table_ref):
        raise ValueError("fixture lacks the expected read-only jump-table dispatch")
    table_va = int(table_ref.group(1), 16)
    table_off = table_va - table.sh_addr
    text = image.sections_by_name[".text"]
    if table_off < 0 or table_off + 32 > table.sh_size:
        raise ValueError("dispatch table reference is outside .rodata")
    targets = [table_va + rel for (rel,) in struct.iter_unpack("<i", table.data[table_off:table_off + 32])]
    if not all(text.sh_addr <= target < text.sh_addr + text.sh_size for target in targets):
        raise ValueError("dispatch table targets must be inside .text")


def check_stripped_input(binary: Path, out: Path) -> None:
    original = out / "unstripped.elf"
    check_switch_input(original, out)
    raw = binary.read_bytes()
    image, before = parse_elf64(raw), parse_elf64(original.read_bytes())
    if image.e_type != 3 or image.symbols or image.sections_by_name.get(".symtab") is not None:
        raise ValueError("input must be a stripped ELF64 ET_DYN")
    phoff, phnum = struct.unpack_from("<Q", raw, 32)[0], struct.unpack_from("<H", raw, 56)[0]
    if any(struct.unpack_from("<I", raw, phoff + 56 * i)[0] == 3 for i in range(phnum)):
        raise ValueError("stripped PIE must not require a dynamic interpreter")
    if (image.e_entry != before.e_entry
            or image.sections_by_name[".text"].data != before.sections_by_name[".text"].data
            or image.sections_by_name[".rodata"].data != before.sections_by_name[".rodata"].data):
        raise ValueError("stripping changed entry, code or jump-table bytes")


def oracle(op: int, a: int, b: int) -> int:
    return {0: a + b, 1: a - b, 2: a * b, 3: a ^ b, 4: a | b,
            5: (a << 1) + b, 6: (a >> 1) - b, 7: a + b + 7}.get(op, -1)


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
        binary = build_static_pie(out)
        report["unstripped_sha256"] = digest(out / "unstripped.elf")
        check_stripped_input(binary, out)
        for op, a, b in CASES:
            expected = oracle(op, a, b)
            expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
            run = out / f"elf64-{len(report['cases'])}"
            command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                       "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                       "--input-binary", str(binary), "--input-entry", "_start",
                       f"--input-arg={op}", f"--input-arg={a}", f"--input-arg={b}",
                       "--expect-exit", str(expected & 0xffffffff),
                       "--expect-output-hex", expected_hex, "--out", str(run)]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
            case = {"format": "elf64-stripped-static-pie", "args": [op, a, b], "expected": expected,
                    "input_sha256": digest(binary), "command": command, "exit": proc.returncode}
            report["cases"].append(case)
            if proc.returncode:
                raise ValueError(f"guest gate failed for ET_DYN {op},{a},{b}: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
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
                raise ValueError(f"guest report or artifact mismatch for ET_DYN {op},{a},{b}")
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
