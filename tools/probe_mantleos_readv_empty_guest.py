#!/usr/bin/env python3
"""Exercise bounded EOF stdin readv vectors through a dropped-in static ELF."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

if __package__:
    from .probe_mantleos_write_bound_guest import validate_input
    from .probe_mantleos_write_rejection_guest import adapter_traps, bytes_at_va
else:
    from probe_mantleos_write_bound_guest import validate_input
    from probe_mantleos_write_rejection_guest import adapter_traps, bytes_at_va

ROOT = Path(__file__).resolve().parents[1]
SOURCE = """.global _start
.type _start,@function
_start:
    mov 16(%rsp),%rbx
    sub $64,%rsp
    movq $0,(%rsp)
    movq $0,8(%rsp)
    movq $-1,16(%rsp)
    movq $0,24(%rsp)
    movq $0,32(%rsp)
    movq $0,40(%rsp)
    movq $-1,48(%rsp)
    movq $0,56(%rsp)
    mov %rsp,%rsi
    mov $4,%edx
    xor %edi,%edi
    cmpl $0x4f52455a,(%rbx)
    jne check_nonzero
    mov $-1,%rsi
    xor %edx,%edx
    jmp ready
check_nonzero:
    cmpl $0x5a4e4f4e,(%rbx)
    jne check_over
    movq $1,24(%rsp)
    jmp ready
check_over:
    cmpl $0x5245564f,(%rbx)
    jne check_max
    movq $4096,8(%rsp)
    movq $1,24(%rsp)
    jmp ready
check_max:
    cmpl $0x5858414d,(%rbx)
    jne check_many
    movq $4096,8(%rsp)
    jmp ready
check_many:
    cmpl $0x594e414d,(%rbx)
    jne check_edge
    mov $5,%edx
    jmp ready
check_edge:
    cmpl $0x45474445,(%rbx)
    jne check_fd
    mov $0x041efff0,%esi
    jmp ready
check_fd:
    cmpl $0x46444142,(%rbx)
    jne ready
    mov $1,%edi
ready:
    mov %rsi,%r12
    mov %rdx,%r13
    mov $11,%r8
    mov $12,%r9
    mov $13,%r10
    xor %eax,%eax
    mov $19,%eax
    cmp %eax,%eax
    syscall
    jne fail
    test %rax,%rax
    jne fail
    test %rdi,%rdi
    jne fail
    cmp %r12,%rsi
    jne fail
    cmp %r13,%rdx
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


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def observed_output(tail, expected):
    _, launch, rest = tail.rpartition(b"\n> spawn\n")
    output, marker, _ = rest.partition(b"SP E=")
    if not launch or not marker:
        return False
    if expected:
        return re.fullmatch(rb"\.*!\.*" + re.escape(expected) + rb"\.*", output) is not None
    return re.fullmatch(rb"\.*!?\.*", output) is not None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("os-root", "kernel", "out"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    report = {"passed": False, "cases": []}
    try:
        report["kernel_sha256"] = digest(args.kernel)
        source, binary = out / "fixture.S", out / "input.elf"
        source.write_text(SOURCE)
        subprocess.run(["clang", "-nostdlib", "-static", "-Wl,-e,_start", str(source), "-o", str(binary)],
                       check=True, timeout=30)
        validate_input(binary.read_bytes())
        report["input_sha256"] = digest(binary)
        for value, expected in (("ZERO", b""), ("ALLZ", b""), ("NONZ", b""),
                                ("MAXX", b""), ("OVER", b""), ("MANY", b""), ("EDGE", b""), ("BADF", b"")):
            run = out / value
            cmd = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                   "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                   "--input-binary", str(binary), "--input-entry", "_start",
                   "--input-process-arg=fixture", "--input-process-arg=" + value,
                   "--input-process-auxv", "--expect-exit", "42",
                   "--expect-output-hex", expected.hex(), "--out", str(run)]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            case = {"value": value, "command": cmd, "gate_exit": proc.returncode}
            report["cases"].append(case)
            if value in ("OVER", "MANY", "EDGE", "BADF"):
                guest = json.loads((run / "report.json").read_text())
                artifact = run / "dropped-in.elf"
                traps = adapter_traps(artifact)
                faults = guest.get("fault_lines", [])
                match = re.search(r"F V=06 E=0000000000000000 RIP=([0-9A-Fa-f]+) CR2=0000000000000000",
                                  faults[0]) if len(faults) == 1 else None
                if not (proc.returncode == 1 and guest["rejected"] and guest["faults"] == 1
                        and guest["observed_exit"] is None and match and traps
                        and int(match[1], 16) == traps[0][1]
                        and bytes_at_va(artifact, int(match[1], 16), 2) == b"\x0f\x0b"
                        and guest["kernel_sha256"] == report["kernel_sha256"]
                        and guest["dropin"]["input_sha256"] == report["input_sha256"]
                        and guest["artifact_sha256"] == digest(artifact)
                        and guest["sidecar_sha256"] == digest(run / "guest.side")):
                    raise ValueError("unsupported read did not fault at adapter trap")
                case["rejection_rip"] = match[1]
                continue
            if proc.returncode:
                raise ValueError("guest gate failed: " + proc.stdout[-1000:] + proc.stderr[-1000:])
            guest = json.loads((run / "report.json").read_text())
            artifact = run / "dropped-in.elf"
            tail = (run / "serial.log").read_bytes()[guest["serial_before_offset"]:]
            if not (guest["passed"] and guest["kernel_resumed"] and guest["shell_challenge_ok"]
                    and guest["entry_ok"] and guest["faults"] == 0 and guest["observed_exit"] == 42
                    and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["dropin"]["input_sha256"] == report["input_sha256"]
                    and guest["dropin"]["process_argv"] == ["fixture", value]
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side")
                    and observed_output(tail, expected)):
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
