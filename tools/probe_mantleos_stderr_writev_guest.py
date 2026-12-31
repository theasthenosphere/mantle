#!/usr/bin/env python3
"""Exercise console stderr writev through the MantleOS process adapter."""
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
    mov 16(%rsp),%rbx
    sub $8192,%rsp
    mov %rsp,%rdi
    mov $4096,%ecx
fill_a:
    movb $65,(%rdi)
    inc %rdi
    dec %ecx
    jnz fill_a
    mov $4096,%ecx
fill_b:
    movb $66,(%rdi)
    inc %rdi
    dec %ecx
    jnz fill_b
    mov %rsp,%rsi
    lea 4096(%rsp),%r14
    sub $64,%rsp
    lea 64(%rsp),%r15
    mov %r15,(%rsp)
    movq $513,8(%rsp)
    mov %r14,16(%rsp)
    movq $511,24(%rsp)
    mov $2,%edx
    cmpb $65,(%rbx)
    je ready
    cmpb $66,(%rbx)
    jne check_over
    movq $1024,8(%rsp)
    movq $0,16(%rsp)
    movq $0,24(%rsp)
    mov %r14,32(%rsp)
    movq $1536,40(%rsp)
    mov %r15,48(%rsp)
    movq $1536,56(%rsp)
    mov $4,%edx
    jmp ready
check_over:
    cmpb $67,(%rbx)
    jne check_fd
    movq $3584,24(%rsp)
    jmp ready
check_fd:
    cmpb $69,(%rbx)
    je ready
    movq $0x041effff,16(%rsp)
    movq $2,24(%rsp)
ready:
    mov %rsp,%rsi
    mov %rdx,%r15
    mov $123,%r12
    mov $124,%r13
    mov $125,%r8
    mov $126,%r9
    mov $127,%r10
    mov $2,%edi
    cmpb $69,(%rbx)
    jne fd_ready
    mov $3,%edi
fd_ready:
    mov $20,%eax
    cmp $2,%rdi
    syscall
    jne fail
    cmp $1024,%rax
    je check_regs
    cmp $4096,%rax
    jne fail
check_regs:
    cmp %r15,%rdx
    jne fail
    cmp %rsp,%rsi
    jne fail
    cmp $2,%rdi
    jne fail
    cmp $123,%r12
    jne fail
    cmp $124,%r13
    jne fail
    cmp $125,%r8
    jne fail
    cmp $126,%r9
    jne fail
    cmp $127,%r10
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
        cases = (
            ("A", (b"A" * 512, b"A", b"B" * 511)),
            ("B", (b"A" * 512, b"A" * 512, b"B" * 512, b"B" * 512,
                   b"B" * 512, b"A" * 512, b"A" * 512, b"A" * 512)),
            ("C", ()), ("D", ()), ("E", ()),
        )
        for i, (value, chunks) in enumerate(cases):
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
            if value in ("C", "D", "E"):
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
                        and b"A" * 32 not in tail and b"B" * 32 not in tail and guest["kernel_sha256"] == report["kernel_sha256"]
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
