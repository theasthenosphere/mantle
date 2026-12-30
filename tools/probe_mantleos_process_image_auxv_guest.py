#!/usr/bin/env python3
"""Opt-in guest probe for a static Linux ELF image auxiliary entries."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ubeloer_primitives.self_compiler.mom.elf_lifter import parse_elf64
from ubeloer_primitives.self_compiler.mom.native_dropin import materialize_dropin_binary

SOURCE = """.global _start
.type _start,@function
_start:
    cmpq $1,(%rsp)
    jne fail
    cmpq $0,16(%rsp)
    jne fail
    cmpq $0,24(%rsp)
    jne fail
    cmpq $6,32(%rsp)
    jne fail
    cmpq $4096,40(%rsp)
    jne fail
    cmpq $3,48(%rsp)
    jne fail
    mov 56(%rsp),%rsi
    test %rsi,%rsi
    jz fail
    cmpl $0x464c457f,-64(%rsi)
    jne fail
    cmpl $1,(%rsi)
    jne fail
    cmpl $5,4(%rsi)
    jne fail
    cmpq $4,64(%rsp)
    jne fail
    cmpq $56,72(%rsp)
    jne fail
    cmpq $5,80(%rsp)
    jne fail
    cmpq $3,88(%rsp)
    jne fail
    cmpq $9,96(%rsp)
    jne fail
    mov 104(%rsp),%rax
    cmp -40(%rsi),%rax
    jne fail
    cmpq $0,112(%rsp)
    jne fail
    cmpq $0,120(%rsp)
    jne fail
    mov $8,%edx
    mov $1,%edi
    mov $1,%eax
    syscall
    cmp $8,%rax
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
        if dis.count("syscall") != 3:
            raise ValueError("expected three source syscall sites")
        for i, enabled in enumerate((True, False)):
            expected_exit = 42 if enabled else 9
            expected_output = bytes.fromhex("0100000005000000") if enabled else b""
            artifact = out / f"guest-{i}.elf"
            artifact.write_bytes(materialize_dropin_binary(
                binary.read_bytes(), "_start", fn_filter=["_start"],
                os_profile="mantleos", process_argv=["fixture"],
                process_auxv=True, process_image_auxv=enabled))
            run = out / f"boot-{i}"
            cmd = [sys.executable, str(ROOT / "tools/test_mantleos_binary_vertical.py"),
                   "--os-root", str(args.os_root.resolve()), "--kernel", str(args.kernel.resolve()),
                   "--artifact", str(artifact), "--expect-exit", str(expected_exit),
                   "--expect-output-hex", expected_output.hex(), "--out", str(run)]
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=240)
            case = {"image_auxv": enabled, "expected_exit": expected_exit,
                    "expected_output_hex": expected_output.hex(),
                    "artifact_sha256": digest(artifact), "command": cmd,
                    "gate_exit": proc.returncode}
            report["cases"].append(case)
            if proc.returncode:
                raise ValueError(f"guest gate failed: {proc.stdout[-1200:]} {proc.stderr[-1200:]}")
            guest = json.loads((run / "report.json").read_text())
            if not (guest["passed"] and guest["shell_challenge_ok"] and guest["kernel_resumed"]
                    and guest["entry_ok"] and guest["faults"] == 0
                    and guest["kernel_sha256"] == report["kernel_sha256"]
                    and guest["artifact_sha256"] == digest(artifact)
                    and guest["sidecar_sha256"] == digest(run / "guest.side")
                    and guest["observed_exit"] == expected_exit
                    and guest["output_observed"]):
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
