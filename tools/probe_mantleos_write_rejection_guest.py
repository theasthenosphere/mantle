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
    mov $4097,%edx
    mov $1,%edi
    mov $1,%eax
    syscall
    jmp fail
descriptor:
    mov $3,%edi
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
    mov $1,%edi
    mov $1,%eax
    syscall
    jmp fail
upper:
    mov $0x041effff,%esi
    mov $2,%edx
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


def adapter_traps(path: Path) -> list[tuple[int, int]]:
    """Decode dispatch and write-guard branch targets in each emitted adapter."""
    data = path.read_bytes()
    phoff = struct.unpack_from("<Q", data, 32)[0]
    size, num = struct.unpack_from("<HH", data, 54)
    if size != 56 or phoff + size * num > len(data):
        raise ValueError("invalid generated program headers")
    signature = bytes.fromhex("48 83 f8 01 0f 84")
    traps = []
    for i in range(num):
        typ, flags, offset, va, _, filesz, _, _ = struct.unpack_from(
            "<IIQQQQQQ", data, phoff + size * i)
        if typ != 1 or not flags & 1:
            continue
        code = data[offset:offset + filesz]
        pos = 0
        while (pos := code.find(signature, pos)) >= 0:
            start = pos
            pos += len(signature)
            # cmp rax,1 / je write / cmp rax,60 / je exit / ud2
            if code[start + 10:start + 16] != bytes.fromhex("48 83 f8 3c 0f 84"):
                raise ValueError("unexpected syscall dispatch")
            write = start + 10 + struct.unpack_from("<i", code, start + 6)[0]
            exit_target = start + 20 + struct.unpack_from("<i", code, start + 16)[0]
            if (code[start + 20:start + 22] != b"\x0f\x0b"
                    or code[exit_target:exit_target + 4] != bytes.fromhex("31 c0 cd 80")):
                raise ValueError("unexpected syscall dispatch trap or exit")
            # Decode descriptor and length guards, then the optional zero-write
            # shortcut and the nonempty buffer range guards.
            if (code[write:write + 10] != bytes.fromhex("48 83 ff 01 74 0a 48 83 ff 02")
                    or code[write + 10:write + 12] != b"\x0f\x85"
                    or code[write + 16:write + 23] != bytes.fromhex("48 81 fa 00 02 00 00")
                    or code[write + 23:write + 25] != b"\x0f\x87"):
                raise ValueError("unexpected write guards")
            cursor = write + 29
            empty_resume = None
            if code[cursor:cursor + 8] == bytes.fromhex("48 85 d2 75 07 31 c0 e9"):
                empty_resume = cursor + 12 + struct.unpack_from("<i", code, cursor + 8)[0]
                cursor += 12
            if (code[cursor:cursor + 7] != bytes.fromhex("48 81 fe 00 00 00 04")
                    or code[cursor + 7:cursor + 9] != b"\x0f\x82"
                    or code[cursor + 13:cursor + 29] != bytes.fromhex(
                        "49 bb 00 00 1f 04 00 00 00 00 49 29 d3 4c 39 de")
                    or code[cursor + 29:cursor + 31] != b"\x0f\x87"):
                raise ValueError("unexpected write buffer guards")
            io = cursor + 35
            if (code[io:io + 4] != bytes.fromhex("48 89 3c 25")
                    or code[io + 8:io + 20] != bytes.fromhex("bf 01 00 00 00 b8 01 00 00 00 cd 80")
                    or code[io + 20:io + 24] != bytes.fromhex("48 8b 3c 25")
                    or code[io + 4:io + 8] != code[io + 24:io + 28]
                    or (empty_resume is not None and empty_resume != io + 28)):
                raise ValueError("unexpected write resume target")
            branch_ends = (write + 16, cursor + 13, cursor + 35)
            targets = [end + struct.unpack_from("<i", code, end - 4)[0] for end in branch_ends]
            trap = targets[0]
            if len(set(targets)) != 1 or code[trap:trap + 2] != b"\x0f\x0b":
                raise ValueError("write guards do not target the same trap")
            chunk = write + 29 + struct.unpack_from("<i", code, write + 25)[0]
            if (code[chunk:chunk + 7] != bytes.fromhex("48 81 fa 00 10 00 00")
                    or code[chunk + 7:chunk + 9] != b"\x0f\x87"
                    or code[chunk + 13:chunk + 20] != bytes.fromhex("48 81 fe 00 00 00 04")
                    or code[chunk + 20:chunk + 22] != b"\x0f\x82"
                    or code[chunk + 26:chunk + 42] != bytes.fromhex(
                        "49 bb 00 00 1f 04 00 00 00 00 49 29 d3 4c 39 de")
                    or code[chunk + 42:chunk + 44] != b"\x0f\x87"):
                raise ValueError("unexpected chunked write guards")
            for end in (chunk + 13, chunk + 26, chunk + 48):
                if end + struct.unpack_from("<i", code, end - 4)[0] != trap:
                    raise ValueError("chunked write guards do not target write trap")
            traps.append((va + start + 20, va + trap))
    return traps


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
        # Each case has its own source syscall in this order. The final
        # syscall is the fixture's failure exit.
        for index, value in enumerate(("len!", "fd!!", "nr!!", "ptr!", "end!")):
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
            traps = adapter_traps(artifact)
            if len(traps) != 6:
                raise ValueError("expected six emitted syscall adapters")
            expected_trap = traps[index][0 if value == "nr!!" else 1]
            faults = guest.get("fault_lines", [])
            match = re.search(r"F V=06 E=0000000000000000 RIP=([0-9A-Fa-f]+) CR2=0000000000000000",
                              faults[0]) if len(faults) == 1 else None
            if not (proc.returncode == 1 and not guest["passed"] and guest["rejected"]
                    and guest["faults"] == 1 and guest["observed_exit"] is None
                    and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["dropin"]["input_sha256"] == report["input_sha256"]
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side") and match
                    and int(match[1], 16) == expected_trap
                    and bytes_at_va(artifact, int(match[1], 16), 2) == b"\x0f\x0b"):
                raise ValueError(f"expected adapter UD2 rejection for {value}: {faults}")
            case["fault_rip"] = match[1]
            case["expected_trap"] = hex(expected_trap)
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
