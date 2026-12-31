#!/usr/bin/env python3
"""Check bounded console stderr writes in a dropped-in ELF."""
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
    sub $4096,%rsp
    mov %rsp,%rsi
    mov %rsp,%rdi
    mov $4096,%ecx
fill:
    movb $65,(%rdi)
    inc %rdi
    dec %ecx
    jnz fill
    mov $4,%edx
    mov $2,%edi
    cmpb $65,(%rbx)
    je ready
    mov $512,%edx
    cmpb $66,(%rbx)
    je ready
    mov $513,%edx
    cmpb $67,(%rbx)
    je ready
    mov $4096,%edx
    cmpb $68,(%rbx)
    je ready
    mov $4,%edx
    mov $3,%edi
    cmpb $69,(%rbx)
    je ready
    mov $2,%edi
    mov $513,%edx
    mov $0x041effff,%esi
ready:
    mov %rdi,%r15
    mov %rsi,%r12
    mov %rdx,%r13
    mov $11,%r8
    mov $12,%r9
    mov $13,%r10
    mov $1,%eax
    cmp %r15,%rdi
    syscall
    jne fail
    cmp %r13,%rax
    jne fail
    cmp %r12,%rsi
    jne fail
    cmp %r13,%rdx
    jne fail
    cmp %r15,%rdi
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


def observed_chunks(tail, length):
    _, launch, rest = tail.rpartition(b"\n> spawn\n")
    output, marker, _ = rest.partition(b"SP E=")
    if not launch or not marker:
        return False
    if length == 0:
        return re.fullmatch(rb"\.*!\.*", output) is not None
    sizes = [512] * (length // 512) + ([length % 512] if length % 512 else [])
    pattern = rb"\.*!\.*" + rb"\.*".join(b"A{" + str(n).encode() + b"}" for n in sizes) + rb"\.*"
    return re.fullmatch(pattern, output) is not None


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
        for value, length in (("A004", 4), ("B512", 512), ("C513", 513), ("D409", 4096),
                              ("EFD3", 0), ("FOUT", 0)):
            run = out / value.strip()
            cmd = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                   "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                   "--input-binary", str(binary), "--input-entry", "_start",
                   "--input-process-arg=fixture", "--input-process-arg=" + value,
                   "--input-process-auxv", "--expect-exit", "42",
                   "--expect-output-hex", (b"A" * min(length, 512)).hex(), "--out", str(run)]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            case = {"value": value, "length": length, "command": cmd, "gate_exit": proc.returncode}
            report["cases"].append(case)
            guest = json.loads((run / "report.json").read_text())
            artifact = run / "dropped-in.elf"
            tail = (run / "serial.log").read_bytes()[guest["serial_before_offset"]:]
            common = (guest["kernel_sha256"] == report["kernel_sha256"]
                      and guest["dropin"]["input_sha256"] == report["input_sha256"]
                      and guest["dropin"]["process_argv"] == ["fixture", value]
                      and guest["artifact_sha256"] == digest(artifact)
                      and guest["sidecar_sha256"] == digest(run / "guest.side"))
            if length:
                if not (proc.returncode == 0 and common and guest["passed"] and guest["kernel_resumed"]
                        and guest["shell_challenge_ok"] and guest["entry_ok"] and guest["faults"] == 0
                        and guest["observed_exit"] == 42 and observed_chunks(tail, length)):
                    raise ValueError("positive write evidence mismatch")
            else:
                faults = guest.get("fault_lines", [])
                match = re.search(r"F V=06 E=0000000000000000 RIP=([0-9A-Fa-f]+) CR2=0000000000000000",
                                  faults[0]) if len(faults) == 1 else None
                traps = adapter_traps(artifact)
                # The kernel's fault report can precede the normal exit marker.
                if not (proc.returncode == 1 and common and guest["rejected"] and guest["faults"] == 1
                        and match and traps and int(match[1], 16) == traps[0][1]
                        and bytes_at_va(artifact, int(match[1], 16), 2) == b"\x0f\x0b"
                        and b"A" * 32 not in tail):
                    raise ValueError("rejected write evidence mismatch")
                case["rejection_rip"] = match[1]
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
