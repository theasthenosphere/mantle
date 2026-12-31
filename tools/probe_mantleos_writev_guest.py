#!/usr/bin/env python3
"""Exercise bounded Linux writev through the MantleOS process adapter."""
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
    from .probe_mantleos_write_rejection_guest import bytes_at_va
else:
    from probe_mantleos_write_bound_guest import validate_input
    from probe_mantleos_write_rejection_guest import bytes_at_va

from ubeloer_primitives.self_compiler.mom.linux_writev import WRITEV_BODY

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """.global _start
.type _start,@function
_start:
    mov 16(%rsp),%rsi
    sub $32,%rsp
    mov %rsi,(%rsp)
    movq $4,8(%rsp)
    add $4,%rsi
    mov %rsi,16(%rsp)
    movq $4,24(%rsp)
    mov 48(%rsp),%rax
    mov %rsp,%r12
    mov $2,%r13d
    mov $8,%r14d
    cmpl $0x4f52455a,(%rax)
    jne check_mix
    xor %r12d,%r12d
    xor %r13d,%r13d
    xor %r14d,%r14d
    jmp ready
check_mix:
    cmpl $0x4458494d,(%rax)
    jne check_all_zero
    movq $0,(%rsp)
    movq $0,8(%rsp)
    mov $4,%r14d
    jmp ready
check_all_zero:
    cmpl $0x5a4c4c41,(%rax)
    jne check_invalid
    movq $0,(%rsp)
    movq $0,8(%rsp)
    movq $0,16(%rsp)
    movq $0,24(%rsp)
    xor %r14d,%r14d
    jmp ready
check_invalid:
    cmpl $0x56444142,(%rax)
    jne ready
    movq $4097,24(%rsp)
ready:
    mov $11,%r8
    mov $12,%r9
    mov $13,%r10
    mov %r12,%rsi
    mov %r13,%rdx
    mov $1,%edi
    mov $20,%eax
    cmp $1,%rdi
    syscall
    jne fail
    cmp %r14,%rax
    jne fail
    cmp $1,%rdi
    jne fail
    cmp %r13,%rdx
    jne fail
    cmp %r12,%rsi
    jne fail
    cmp $11,%r8
    jne fail
    cmp $12,%r9
    jne fail
    cmp $13,%r10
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


def observed_chunks(tail: bytes, chunks: tuple[bytes, ...]) -> bool:
    _, launch, rest = tail.rpartition(b"\n> spawn\n")
    output, marker, _ = rest.partition(b"SP E=")
    if not launch or not marker:
        return False
    if not chunks:
        return re.fullmatch(rb"\.*!?\.*", output) is not None
    pattern = rb"\.*!\.*" + rb"\.*".join(re.escape(chunk) for chunk in chunks) + rb"\.*"
    return re.fullmatch(pattern, output) is not None


def observed_output(tail: bytes, value: bytes) -> bool:
    return len(value) == 8 and observed_chunks(tail, (value[:4], value[4:]))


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
        for i, value in enumerate(("ABCDEFGH", "01234567", "ZEROblah", "MIXDefgh", "ALLZxxxx", "BADVxxxx")):
            chunks = (() if value.startswith(("ZERO", "ALLZ")) else
                      (value[4:].encode(),) if value.startswith("MIXD") else
                      (value[:4].encode(), value[4:].encode()))
            run = out / f"boot-{i}"
            command = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                       "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                       "--input-binary", str(binary), "--input-entry", "_start",
                       "--input-process-arg=fixture", f"--input-process-arg={value}",
                       "--input-process-auxv", "--expect-exit", "42",
                       "--expect-output-hex", (chunks[0] if chunks else b"").hex(), "--out", str(run)]
            proc = subprocess.run(command, capture_output=True, text=True, timeout=180)
            case = {"value": value, "command": command, "gate_exit": proc.returncode}
            report["cases"].append(case)
            guest = json.loads((run / "report.json").read_text())
            artifact = run / "dropped-in.elf"
            tail = (run / "serial.log").read_bytes()[guest["serial_before_offset"]:]
            if value == "BADVxxxx":
                faults = guest.get("fault_lines", [])
                match = re.search(r"F V=06 E=0000000000000000 RIP=([0-9A-Fa-f]+) CR2=0000000000000000",
                                  faults[0]) if len(faults) == 1 else None
                raw = artifact.read_bytes()
                # The first syscall in the fixture is writev. Its adapter
                # contains the first body, whose final UD2 must be observed.
                body_offset = raw.find(WRITEV_BODY)
                phoff = int.from_bytes(raw[32:40], "little")
                phsize = int.from_bytes(raw[54:56], "little")
                phnum = int.from_bytes(raw[56:58], "little")
                addresses = []
                for n in range(phnum):
                    typ, flags, off, va, _, size, _, _ = struct.unpack_from(
                        "<IIQQQQQQ", raw, phoff + n * phsize)
                    if typ == 1 and flags & 1 and off <= body_offset < off + size:
                        addresses.append(va + body_offset - off)
                if not (proc.returncode == 1 and guest["rejected"] and guest["faults"] == 1
                        and guest["observed_exit"] is None and match and body_offset >= 0
                        and addresses
                        and WRITEV_BODY[-5:] == bytes.fromhex("0f 0b 31 c0 90")
                        and int(match[1], 16) == addresses[0] + len(WRITEV_BODY) - 5
                        and bytes_at_va(artifact, int(match[1], 16), 2) == b"\x0f\x0b"
                        and b"BADV" not in tail and guest["kernel_sha256"] == report["kernel_sha256"]
                        and guest["dropin"]["input_sha256"] == report["input_sha256"]
                        and guest["artifact_sha256"] == digest(artifact)
                        and guest["sidecar_sha256"] == digest(run / "guest.side")):
                    raise ValueError("invalid second vector was not rejected before output")
                case["rejection_rip"] = match[1]
                case["artifact_sha256"] = digest(artifact)
                continue
            if proc.returncode:
                raise ValueError(f"guest gate failed: {proc.stdout[-1000:]} {proc.stderr[-1000:]}")
            if not (guest["passed"] and guest["kernel_resumed"] and guest["shell_challenge_ok"]
                    and guest["entry_ok"] and guest["faults"] == 0 and guest["observed_exit"] == 42
                    and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["dropin"]["input_sha256"] == report["input_sha256"]
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side")
                    and observed_chunks(tail, chunks)):
                raise ValueError("guest evidence mismatch")
            case["artifact_sha256"] = digest(artifact)
        report["passed"] = True
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        report["error"] = str(exc)
    finally:
        (out / "probe-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"passed": report["passed"], "report": str(out / "probe-report.json"),
                      "error": report.get("error")}, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
