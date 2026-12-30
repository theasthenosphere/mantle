#!/usr/bin/env python3
"""Opt-in QEMU guest probe for a stripped static PIE."""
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
__attribute__((noinline, noclone))
static int64_t step(int64_t n) {
    return 3 * n + 7;
}
int64_t stripped_entry(int64_t n) {
    int64_t first = step(n);
    return first + step(n + 2);
}
"""
CASES = (-7, 0, 5, 100)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_stripped_pie(out: Path) -> Path:
    source, original, binary = out / "fixture.c", out / "unstripped.elf", out / "input.elf"
    source.write_text(SOURCE, encoding="utf-8")
    subprocess.run(["gcc", "-O2", "-fPIE", "-nostdlib", "-static-pie",
                    "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
                    "-fno-optimize-sibling-calls", "-Wl,-e,stripped_entry",
                    str(source), "-o", str(original)],
                   check=True, capture_output=True, timeout=30)
    subprocess.run(["strip", "--strip-all", "-o", str(binary), str(original)],
                   check=True, capture_output=True, timeout=30)
    return binary


def check_stripped_input(binary: Path, out: Path) -> None:
    raw = binary.read_bytes()
    image = parse_elf64(raw)
    original = parse_elf64((out / "unstripped.elf").read_bytes())
    if image.e_type != 3 or image.sections_by_name.get(".symtab") is not None or image.symbols:
        raise ValueError("input must be a stripped ELF64 ET_DYN")
    phoff, phnum = struct.unpack_from("<Q", raw, 32)[0], struct.unpack_from("<H", raw, 56)[0]
    if any(struct.unpack_from("<I", raw, phoff + 56 * i)[0] == 3 for i in range(phnum)):
        raise ValueError("static PIE must not require a dynamic interpreter")
    symbols = {s.name: s for s in original.symbols}
    if not all(name in symbols for name in ("step", "stripped_entry")):
        raise ValueError("unstripped input lacks the entry or helper")
    if (image.e_entry != original.e_entry or image.e_entry != symbols["stripped_entry"].st_value
            or image.sections_by_name[".text"].data != original.sections_by_name[".text"].data):
        raise ValueError("stripping changed entry or executable code")
    dis = subprocess.run(["objdump", "-d", "-M", "intel", str(binary)], check=True,
                         capture_output=True, text=True, timeout=30).stdout
    (out / "input.disassembly.txt").write_text(dis, encoding="utf-8")
    calls = re.findall(r"\bcall\s+(?:0x)?([0-9a-f]+)\b", dis)
    if len(calls) != 2 or any(int(addr, 16) != symbols["step"].st_value for addr in calls):
        raise ValueError("stripped entry must directly call the same helper twice")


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
        check_stripped_input(binary, out)
        for delta in CASES:
            expected = 6 * delta + 20
            expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
            run = out / f"elf64-{len(report['cases'])}"
            command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                       "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                       "--input-binary", str(binary), "--input-entry", "_start",
                       f"--input-arg={delta}",
                       "--expect-exit", str(expected & 0xffffffff),
                       "--expect-output-hex", expected_hex, "--out", str(run)]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
            case = {"format": "elf64-static-pie", "args": [delta], "expected": expected,
                    "input_sha256": digest(binary), "command": command, "exit": proc.returncode}
            report["cases"].append(case)
            if proc.returncode:
                raise ValueError(f"guest gate failed for ET_DYN {delta}: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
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
