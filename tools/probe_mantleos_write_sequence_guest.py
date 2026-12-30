#!/usr/bin/env python3
"""Opt-in guest probe for bounded Linux stdout writes."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64

SOURCE = """.global _start
.type _start,@function
_start:
    cmpq $2,(%rsp)
    jne fail
    mov 16(%rsp),%rsi
    test %rsi,%rsi
    jz fail
    mov $4,%edx
    mov $1,%edi
    mov $1,%eax
    syscall
    cmp $4,%rax
    jne fail
    mov 16(%rsp),%rsi
    add $4,%rsi
    mov $4,%edx
    mov $1,%edi
    mov $1,%eax
    syscall
    cmp $4,%rax
    jne fail
    mov 16(%rsp),%rsi
    mov $0,%edx
    mov $1,%edi
    mov $1,%eax
    syscall
    test %rax,%rax
    jne fail
    mov $42,%edi
    mov $60,%eax
    syscall
fail:
    mov $9,%edi
    mov $60,%eax
    syscall
.size _start,.-_start
"""


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def observed_write_sequence(tail: bytes, value: bytes) -> bool:
    """Match both writes between the spawn echo and the kernel exit marker."""
    if len(value) != 8:
        return False
    _, launch, after = tail.rpartition(b"\n> spawn\n!")
    if not launch:
        return False
    output, marker, _ = after.partition(b"SP E=")
    pattern = rb"\.*" + re.escape(value[:4]) + rb"\.*" + re.escape(value[4:]) + rb"\.*"
    return bool(marker and re.fullmatch(pattern, output))


def validate_input(data: bytes) -> None:
    image = parse_elf64(data)
    if image.e_type != 2:
        raise ValueError("expected static ET_EXEC")
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phsize, phnum = struct.unpack_from("<HH", data, 54)
    if phsize != 56 or phoff + phsize * phnum > len(data):
        raise ValueError("invalid program headers")
    if any(struct.unpack_from("<I", data, phoff + i * phsize)[0] in (2, 3)
           for i in range(phnum)):
        raise ValueError("dynamic or interpreter input unsupported")
    entry = next((s for s in image.symbols if s.name == "_start"), None)
    if entry is None or entry.st_value != image.e_entry:
        raise ValueError("ELF entry must be the _start symbol")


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
        dis = subprocess.run(["objdump", "-d", str(binary)], check=True,
                             capture_output=True, text=True, timeout=30).stdout
        (out / "input.disassembly.txt").write_text(dis)
        if dis.count("syscall") != 5:
            raise ValueError("expected five source syscall sites")
        for i, value in enumerate(("ABCDEFGH", "01234567")):
            expected_exit = 42
            # The gate checks the first chunk. The probe checks both chunks
            # with optional incidental kernel debug periods below.
            expected_output = value[:4].encode()
            run = out / f"boot-{i}"
            cmd = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                   "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                   "--input-binary", str(binary), "--input-entry", "_start",
                   "--input-process-arg=fixture", f"--input-process-arg={value}",
                   "--input-process-auxv", "--expect-exit", str(expected_exit),
                   "--expect-output-hex", expected_output.hex(), "--out", str(run)]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
            case = {"value": value, "expected_exit": expected_exit,
                    "expected_output_hex": expected_output.hex(),
                    "command": cmd, "gate_exit": proc.returncode}
            report["cases"].append(case)
            if proc.returncode:
                raise ValueError(f"guest gate failed: {proc.stdout[-1200:]} {proc.stderr[-1200:]}")
            guest = json.loads((run / "report.json").read_text())
            artifact = run / "dropped-in.elf"
            tail = (run / "serial.log").read_bytes()[guest["serial_before_offset"]:]
            sequence_ok = observed_write_sequence(tail, value.encode())
            case["artifact_sha256"] = digest(artifact)
            case["write_sequence_observed"] = sequence_ok
            if not (guest["passed"] and guest["shell_challenge_ok"] and guest["kernel_resumed"]
                    and guest["entry_ok"] and guest["faults"] == 0
                    and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["dropin"]["input_sha256"] == report["input_sha256"]
                    and guest["dropin"]["process_argv"] == ["fixture", value]
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side")
                    and guest["observed_exit"] == expected_exit
                    and guest["output_observed"] and sequence_ok):
                raise ValueError("guest evidence mismatch")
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
