#!/usr/bin/env python3
"""Opt-in QEMU guest probe for indexed mutable data in dropped-in binaries."""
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
static volatile int64_t cells[4] = {3, 5, 7, 11};
int64_t update_cells(uint64_t i, uint64_t j, int64_t delta) {
    i &= 3;
    j &= 3;
    cells[i] += delta;
    return 100 * cells[j] + cells[i];
}
"""
CASES = ((2, 2, 5), (2, 1, 5), (7, 3, -4), (0, 2, 0))
DATA_BASE = 0x04100000


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_data_segment(path: Path) -> None:
    """Require initialized, writable guest data at the requested address."""
    data = path.read_bytes()
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    for i in range(phnum):
        typ, flags, offset, va, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + 56 * i
        )
        if typ == 1 and va == DATA_BASE and flags == 6 and filesz and memsz >= filesz:
            if struct.pack("<qqqq", 3, 5, 7, 11) in data[offset:offset + filesz]:
                return
    raise ValueError("missing initialized writable data at the requested guest base")


def check_indexed_accesses(binary: Path, fmt: str, out: Path) -> None:
    dis = subprocess.run(["objdump", "-d", "-M", "intel", str(binary)], check=True,
                         capture_output=True, text=True, timeout=30).stdout
    (out / f"{fmt}.disassembly.txt").write_text(dis)
    store = re.search(r"\bmov\s+QWORD PTR \[[a-z0-9]+\+[a-z0-9]+\*8\],", dis)
    loads = re.findall(r"\bmov\s+[a-z0-9]+,QWORD PTR \[[a-z0-9]+\+[a-z0-9]+\*8\]", dis)
    if not store or len(loads) < 3 or not re.search(
        r"\bmov\s+[a-z0-9]+,QWORD PTR \[[a-z0-9]+\+[a-z0-9]+\*8\]", dis[store.end():]
    ):
        raise ValueError(f"{fmt} fixture lacks indexed 64-bit store and subsequent load")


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
            check_indexed_accesses(binary, fmt, out)
            for i, j, delta in CASES:
                cells = [3, 5, 7, 11]
                cells[i & 3] += delta
                expected = 100 * cells[j & 3] + cells[i & 3]
                expected_hex = (expected & ((1 << 64) - 1)).to_bytes(8, "little").hex()
                run = out / f"{fmt}-{len(report['cases'])}"
                command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                           "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                           "--input-binary", str(binary), "--input-entry", "update_cells",
                           f"--input-arg={i}", f"--input-arg={j}", f"--input-arg={delta}",
                           "--input-data-base", hex(DATA_BASE), "--expect-exit", str(expected & 0xffffffff),
                           "--expect-output-hex", expected_hex, "--out", str(run)]
                proc = subprocess.run(command, capture_output=True, text=True, timeout=300)
                case = {"format": fmt, "args": [i, j, delta], "alias": (i & 3) == (j & 3), "expected": expected,
                        "input_sha256": digest(binary), "command": command, "exit": proc.returncode}
                report["cases"].append(case)
                if proc.returncode:
                    raise ValueError(f"guest gate failed for {fmt} {i},{j},{delta}: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
                guest = json.loads((run / "report.json").read_text())
                artifact = run / "dropped-in.elf"
                check_data_segment(artifact)
                if not (guest["passed"] and guest["shell_challenge_ok"] and guest["kernel_resumed"]
                        and guest["entry_ok"] and guest["faults"] == 0
                        and guest["kernel_sha256"] == report["kernel_sha256"]
                        and guest["observed_exit"] == expected & 0xffffffff
                        and guest["output_observed"] and guest["expected_output_hex"] == expected_hex
                        and guest["dropin"]["input_sha256"] == digest(binary)
                        and guest["artifact_sha256"] == digest(artifact)
                        and guest["sidecar_sha256"] == digest(run / "guest.side")):
                    raise ValueError(f"guest report or artifact mismatch for {fmt} {i},{j},{delta}")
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
