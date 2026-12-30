#!/usr/bin/env python3
"""Check that unsupported Linux syscall requests trap in the dropped-in guest."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

if __package__:
    from .probe_mantleos_write_bound_guest import validate_input
else:
    from probe_mantleos_write_bound_guest import validate_input

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """.global _start
.type _start,@function
_start:
    mov 16(%rsp),%rsi
    cmpl $0x216e656c,(%rsi)
    je length
    cmpl $0x21216466,(%rsi)
    je descriptor
    cmpl $0x2121726e,(%rsi)
    je number
    cmpl $0x21727470,(%rsi)
    je pointer
    cmpl $0x21646e65,(%rsi)
    je upper
    jmp fail
length:
    mov $513,%edx
    jmp write
descriptor:
    mov $2,%edi
    mov $1,%edx
    mov $1,%eax
    syscall
    jmp fail
number:
    mov $99,%eax
    syscall
    jmp fail
pointer:
    mov $0,%esi
    mov $1,%edx
    jmp write
upper:
    mov $0x041effff,%esi
    mov $2,%edx
write:
    mov $1,%edi
    mov $1,%eax
    syscall
fail:
    mov $9,%edi
    mov $60,%eax
    syscall
.size _start,.-_start
"""


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bytes_at_va(path: Path, address: int, count: int) -> bytes:
    data = path.read_bytes()
    phoff = struct.unpack_from("<Q", data, 32)[0]
    size, num = struct.unpack_from("<HH", data, 54)
    if size != 56 or phoff + size * num > len(data):
        raise ValueError("invalid generated program headers")
    for i in range(num):
        typ, flags, offset, va, _, filesz, _, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + size * i)
        if typ == 1 and flags & 1 and va <= address and address + count <= va + filesz:
            start = offset + address - va
            return data[start:start + count]
    raise ValueError("fault RIP is outside the executable load")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--os-root", type=Path, required=True)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "cases": []}
    try:
        report["kernel_sha256"] = digest(args.kernel)
        source, binary = out / "fixture.S", out / "input.elf"
        source.write_text(SOURCE)
        subprocess.run(["clang", "-nostdlib", "-static", "-Wl,-e,_start",
                        str(source), "-o", str(binary)], check=True, timeout=30)
        validate_input(binary.read_bytes())
        report["input_sha256"] = digest(binary)
        for value in ("len!", "fd!!", "nr!!", "ptr!", "end!"):
            run = out / value.replace("!", "")
            command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                       "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                       "--input-binary", str(binary), "--input-entry", "_start",
                       "--input-process-arg=fixture", f"--input-process-arg={value}",
                       "--input-process-auxv", "--expect-output-hex", "",
                       "--run-timeout", "10", "--out", str(run)]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=180)
            case = {"value": value, "command": command, "gate_exit": proc.returncode}
            report["cases"].append(case)
            guest = json.loads((run / "report.json").read_text())
            artifact = run / "dropped-in.elf"
            faults = guest.get("fault_lines", [])
            match = re.search(r"F V=06 E=0000000000000000 RIP=([0-9A-Fa-f]+) CR2=0000000000000000",
                              faults[0]) if len(faults) == 1 else None
            if not (proc.returncode == 1 and not guest["passed"] and guest["rejected"]
                    and guest["faults"] == 1 and guest["observed_exit"] is None
                    and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["dropin"]["input_sha256"] == report["input_sha256"]
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side") and match
                    and bytes_at_va(artifact, int(match[1], 16), 2) == b"\x0f\x0b"):
                raise ValueError(f"expected adapter UD2 rejection for {value}: {faults}")
            case["fault_rip"] = match[1]
            case["artifact_sha256"] = digest(artifact)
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
